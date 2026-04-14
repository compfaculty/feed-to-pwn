package parser

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"feed-to-pwn/internal/intel"
	"feed-to-pwn/internal/storage"
)

const httpxIndexSep = "|"

var cveIDInString = regexp.MustCompile(`(?i)CVE-\d{4}-\d{4,}`)

// jobCorrelateState is built once per scan job and shared across correlation events.
type jobCorrelateState struct {
	httpxHaystacks map[string]string
	strictFP       bool
}

// nucleiStrictFingerprint returns true unless NUCLEI_STRICT_FINGERPRINT is set to a
// disabling value (0, false, off, no). When strict, Nuclei findings are not stored if
// intel has no product/vendor tokens to verify against httpx.
func nucleiStrictFingerprint() bool {
	v := strings.TrimSpace(strings.ToLower(os.Getenv("NUCLEI_STRICT_FINGERPRINT")))
	switch v {
	case "", "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return true
	}
}

func indexHttpxProbes(events []json.RawMessage) map[string]string {
	out := make(map[string]string)
	for _, raw := range events {
		var peek struct {
			Event string `json:"event"`
		}
		if json.Unmarshal(raw, &peek) != nil || strings.TrimSpace(peek.Event) != "httpx_probe" {
			continue
		}
		key, hay, ok := httpxProbeIndexEntry(raw)
		if !ok {
			continue
		}
		if prev := out[key]; prev != "" {
			out[key] = prev + " " + hay
		} else {
			out[key] = hay
		}
	}
	return out
}

func httpxProbeIndexEntry(raw []byte) (key string, haystack string, ok bool) {
	var ev struct {
		CVEID  string          `json:"cve_id"`
		Record json.RawMessage `json:"record"`
	}
	if err := json.Unmarshal(raw, &ev); err != nil {
		return "", "", false
	}
	cveID := strings.TrimSpace(ev.CVEID)
	if cveID == "" {
		return "", "", false
	}
	var rec struct {
		URL    string   `json:"url"`
		IP     string   `json:"ip"`
		Port   string   `json:"port"`
		Title  string   `json:"title"`
		Server string   `json:"server"`
		Tech   []string `json:"tech"`
	}
	if err := json.Unmarshal(ev.Record, &rec); err != nil {
		return "", "", false
	}
	u := strings.TrimSpace(rec.URL)
	if u == "" {
		return "", "", false
	}
	ipStr, portNum := httpxHostPort(rec.IP, rec.Port, u)
	if ipStr == "" || portNum <= 0 {
		return "", "", false
	}
	key = httpxIndexKey(cveID, ipStr, portNum)
	var b strings.Builder
	b.WriteString(strings.ToLower(rec.Title))
	b.WriteByte(' ')
	b.WriteString(strings.ToLower(rec.Server))
	for _, t := range rec.Tech {
		t = strings.TrimSpace(t)
		if t == "" {
			continue
		}
		b.WriteByte(' ')
		b.WriteString(strings.ToLower(t))
	}
	return key, b.String(), true
}

func httpxIndexKey(cveID, ip string, port int) string {
	return strings.ToUpper(strings.TrimSpace(cveID)) + httpxIndexSep + canonIP(ip) + httpxIndexSep + strconv.Itoa(port)
}

// templateIDMatchesJobCVE returns true if the Nuclei template identity corresponds to the job CVE.
func templateIDMatchesJobCVE(templateID, jobCVE string) bool {
	job := strings.TrimSpace(jobCVE)
	if job == "" {
		return false
	}
	tid := strings.TrimSpace(templateID)
	if tid == "" {
		return false
	}
	if strings.EqualFold(tid, job) {
		return true
	}
	for _, m := range cveIDInString.FindAllString(tid, -1) {
		if strings.EqualFold(strings.TrimSpace(m), job) {
			return true
		}
	}
	return false
}

func intelProductVendor(ctx context.Context, st *storage.Store, cveID string) (product, vendor string, err error) {
	data, err := st.GetIntel(ctx, cveID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", "", nil
		}
		return "", "", err
	}
	var rec intel.ReconInput
	if err := json.Unmarshal(data, &rec); err != nil {
		return "", "", nil
	}
	return strings.TrimSpace(rec.Product), strings.TrimSpace(rec.Vendor), nil
}

const minIntelTokenRunes = 3

func intelTokens(product, vendor string) []string {
	seen := map[string]struct{}{}
	var out []string
	addPhrase := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" {
			return
		}
		compact := strings.ToLower(strings.Join(strings.Fields(s), ""))
		if len([]rune(compact)) >= minIntelTokenRunes {
			if _, ok := seen[compact]; !ok {
				seen[compact] = struct{}{}
				out = append(out, compact)
			}
		}
		for _, tok := range splitIntelWords(s) {
			if _, ok := seen[tok]; !ok {
				seen[tok] = struct{}{}
				out = append(out, tok)
			}
		}
	}
	addPhrase(product)
	addPhrase(vendor)
	return out
}

func splitIntelWords(s string) []string {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	var cur []rune
	var out []string
	flush := func() {
		if len(cur) < minIntelTokenRunes {
			cur = cur[:0]
			return
		}
		out = append(out, string(cur))
		cur = cur[:0]
	}
	for _, r := range strings.ToLower(s) {
		if unicode.IsLetter(r) || unicode.IsNumber(r) {
			cur = append(cur, r)
		} else {
			flush()
		}
	}
	flush()
	return out
}

func haystackContainsToken(hay string, tok string) bool {
	if tok == "" {
		return false
	}
	return strings.Contains(hay, tok)
}

// nucleiMatchPassesGate enforces template-id consistency and optional intel/httpx alignment.
func nucleiMatchPassesGate(ctx context.Context, st *storage.Store, cveID string, match *NucleiMatch, state *jobCorrelateState) (bool, error) {
	if match == nil {
		return false, nil
	}
	if !templateIDMatchesJobCVE(match.TemplateID, cveID) {
		return false, nil
	}
	if state == nil {
		state = &jobCorrelateState{httpxHaystacks: nil, strictFP: true}
	}
	product, vendor, err := intelProductVendor(ctx, st, cveID)
	if err != nil {
		return false, err
	}
	hasIntel := product != "" || vendor != ""
	if !hasIntel {
		if state.strictFP {
			return false, nil
		}
		return true, nil
	}
	key := httpxIndexKey(cveID, match.IP, match.Port)
	hay := strings.TrimSpace(state.httpxHaystacks[key])
	if hay == "" {
		return false, nil
	}
	toks := intelTokens(product, vendor)
	for _, tok := range toks {
		if haystackContainsToken(hay, tok) {
			return true, nil
		}
	}
	return false, nil
}
