package parser

import (
	"context"
	"encoding/json"
	"os"
	"strconv"
	"strings"

	"feed-to-pwn/internal/storage"
)

type promotionSignals struct {
	hasVulscan      bool
	hasNmapService  bool
	hasIntelHTTPX   bool
	vulscanMatchers []string
}

type promotionScore struct {
	Value   float64
	Reasons []string
}

func scorePromotionSignals(s promotionSignals) promotionScore {
	score := 0.0
	var reasons []string
	if s.hasVulscan {
		score += vulscanWeight()
		reasons = append(reasons, "vulscan_candidate")
	}
	if s.hasNmapService {
		score += 0.35
		reasons = append(reasons, "nmap_service_fingerprint")
	}
	if s.hasIntelHTTPX {
		score += 0.35
		reasons = append(reasons, "httpx_intel_token_match")
	}
	return promotionScore{Value: score, Reasons: reasons}
}

func promoteContextFindings(ctx context.Context, st *storage.Store, jobID string, events []json.RawMessage, state *jobCorrelateState) (int, error) {
	cves := cveIDsFromEvents(events)
	if len(cves) == 0 {
		return 0, nil
	}
	threshold := confirmationThreshold()
	inserted := 0
	for _, cveID := range cves {
		product, vendor, err := intelProductVendor(ctx, st, cveID)
		if err != nil {
			return inserted, err
		}
		toks := intelTokens(product, vendor)
		rows, err := st.ListFindingsByCVEKind(ctx, cveID, "context", 2000, 0)
		if err != nil {
			return inserted, err
		}
		byTarget := make(map[string]*promotionSignals)
		ipByKey := make(map[string]string)
		portByKey := make(map[string]int)
		for _, r := range rows {
			if strings.TrimSpace(r.JobID) != strings.TrimSpace(jobID) {
				continue
			}
			ip := canonIP(strings.TrimSpace(r.IP))
			if ip == "" || r.Port <= 0 {
				continue
			}
			key := ip + "|" + strconv.Itoa(r.Port)
			s := byTarget[key]
			if s == nil {
				s = &promotionSignals{}
				byTarget[key] = s
			}
			ipByKey[key] = ip
			portByKey[key] = r.Port
			switch strings.ToLower(strings.TrimSpace(r.Tool)) {
			case "vulscan":
				s.hasVulscan = true
				if m := strings.TrimSpace(r.MatcherName); m != "" {
					s.vulscanMatchers = append(s.vulscanMatchers, m)
				}
			case "nmap":
				if nmapEvidenceLooksFingerprinted(r.Evidence) {
					s.hasNmapService = true
				}
			}
		}

		for key, s := range byTarget {
			ip := ipByKey[key]
			port := portByKey[key]
			if ip == "" || port <= 0 {
				continue
			}
			if len(toks) > 0 && state != nil {
				hay := strings.ToLower(strings.TrimSpace(state.httpxHaystacks[httpxIndexKey(cveID, ip, port)]))
				if hay != "" {
					for _, tok := range toks {
						if haystackContainsToken(hay, tok) {
							s.hasIntelHTTPX = true
							break
						}
					}
				}
			}
			scored := scorePromotionSignals(*s)
			if scored.Value < threshold {
				continue
			}
			ev, _ := json.Marshal(map[string]any{
				"source":            "confidence_promoter",
				"score":             scored.Value,
				"threshold":         threshold,
				"reasons":           scored.Reasons,
				"vulscan_matchers":  s.vulscanMatchers,
				"product":           product,
				"vendor":            vendor,
				"target_ip":         ip,
				"target_port":       port,
				"promotion_version": "v1",
			})
			if err := st.UpsertFinding(ctx, storage.Finding{
				JobID:       jobID,
				CVEID:       cveID,
				Kind:        "confirmed",
				IP:          ip,
				Port:        port,
				Target:      formatHostPort(ip, port),
				Tool:        "correlator",
				TemplateID:  "confidence/multi-signal-v1",
				MatcherName: "vulscan+nmap+httpx",
				Severity:    "medium",
				Evidence:    ev,
			}); err != nil {
				return inserted, err
			}
			inserted++
		}
	}
	return inserted, nil
}

func cveIDsFromEvents(events []json.RawMessage) []string {
	seen := make(map[string]struct{})
	var out []string
	for _, raw := range events {
		var ev struct {
			CVEID string `json:"cve_id"`
		}
		if json.Unmarshal(raw, &ev) != nil {
			continue
		}
		id := strings.ToUpper(strings.TrimSpace(ev.CVEID))
		if id == "" {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out
}

func nmapEvidenceLooksFingerprinted(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return false
	}
	var v struct {
		Service string `json:"service"`
		Product string `json:"product"`
		Version string `json:"version"`
	}
	if json.Unmarshal(raw, &v) != nil {
		return false
	}
	return strings.TrimSpace(v.Service) != "" || strings.TrimSpace(v.Product) != "" || strings.TrimSpace(v.Version) != ""
}

func vulscanWeight() float64 {
	v := strings.TrimSpace(os.Getenv("VULSCAN_CONFIDENCE_WEIGHT"))
	if v == "" {
		return 0.35
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil || f <= 0 || f > 1 {
		return 0.35
	}
	return f
}

func confirmationThreshold() float64 {
	return 0.90
}
