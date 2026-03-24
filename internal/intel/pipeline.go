package intel

import (
	"context"
	"fmt"
	"log"
	"regexp"
	"sort"
	"strings"

	"feed-to-pwn/internal/feed"
	"golang.org/x/net/html"
)

var cveRe = regexp.MustCompile(`CVE-\d{4}-\d{4,}`)
var versionStartRE = regexp.MustCompile(`^\d+\.\d+`)

type fetcher interface {
	Get(ctx context.Context, url string) ([]byte, error)
}

type Pipeline struct {
	httpClient fetcher
	logger     *log.Logger
}

func NewPipeline(httpClient fetcher, logger *log.Logger) *Pipeline {
	return &Pipeline{
		httpClient: httpClient,
		logger:     logger,
	}
}

func (p *Pipeline) ProcessFeed(ctx context.Context, feedURL string) ([]ReconInput, error) {
	blob, err := p.httpClient.Get(ctx, feedURL)
	if err != nil {
		return nil, fmt.Errorf("fetch feed: %w", err)
	}

	atom, err := feed.ParseAtom(blob)
	if err != nil {
		return nil, err
	}

	out := make([]ReconInput, 0, len(atom.Entries))
	for _, e := range atom.Entries {
		summary := e.ParseSummary()
		rec := ReconInput{
			CVEID:       firstNonEmpty(summary.CVEID, extractCVEID(e.Title)),
			Title:       strings.TrimSpace(e.Title),
			PublishedAt: strings.TrimSpace(e.Published),
			DetailURL:   e.DetailURL(),
			RawSignals:  map[string]string{},
		}
		if rec.PublishedAt == "" {
			rec.PublishedAt = strings.TrimSpace(e.Updated)
		}
		if rec.PublishedAt == "" {
			rec.PublishedAt = strings.TrimSpace(atom.Updated)
		}
		rec.Description = strings.TrimSpace(summary.Description)
		if summary.Severity != "" {
			rec.RawSignals["feed_severity"] = summary.Severity
		}
		if summary.Score > 0 {
			rec.RawSignals["feed_cvss"] = fmt.Sprintf("%.1f", summary.Score)
		}
		if rec.CVEID == "" {
			continue
		}

		detailBlob, err := p.httpClient.Get(ctx, rec.DetailURL)
		if err != nil {
			p.logger.Printf("detail fetch failed for %s: %v", rec.CVEID, err)
			out = append(out, rec)
			continue
		}

		p.enrichFromHTML(detailBlob, &rec)
		p.defaultsFromText(&rec)
		out = append(out, rec)
	}

	return out, nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func extractCVEID(s string) string {
	m := cveRe.FindString(strings.ToUpper(s))
	return strings.TrimSpace(m)
}

func (p *Pipeline) enrichFromHTML(content []byte, rec *ReconInput) {
	root, err := html.Parse(strings.NewReader(string(content)))
	if err != nil {
		p.logger.Printf("html parse failed for %s: %v", rec.CVEID, err)
		return
	}

	text := normalizeSpace(nodeTextVisible(root))
	rec.Description = extractDescription(root, text)

	rec.AttackVector = inferAttackVector(text)
	rec.VulnType = inferVulnType(rec.Title + " " + rec.Description + " " + text)
	rec.Protocols, rec.Ports = inferProtocolsAndPorts(rec.Title + " " + rec.Description + " " + text)
	rec.References = extractReferences(root)

	vendor, product := inferVendorProduct(rec.Title, text)
	rec.Vendor = vendor
	rec.Product = product
	rec.AffectedVersions = inferVersions(text)
	rec.ServiceFingerprints = inferServiceFingerprints(rec.Product, rec.Vendor, rec.AffectedVersions, rec.Protocols)
	rec.RawSignals["source"] = "atom+detail_html"
}

func (p *Pipeline) defaultsFromText(rec *ReconInput) {
	if rec.AttackVector == "" {
		rec.AttackVector = "unknown"
	}
	if len(rec.Protocols) == 0 {
		rec.Protocols = []string{"tcp"}
	}
	if len(rec.Ports) == 0 {
		rec.Ports = []int{80, 443}
	}
}

func normalizeSpace(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func nodeTextVisible(n *html.Node) string {
	if n == nil {
		return ""
	}
	var b strings.Builder
	var walk func(*html.Node)
	walk = func(cur *html.Node) {
		if cur.Type == html.ElementNode && (cur.Data == "script" || cur.Data == "style" || cur.Data == "noscript") {
			return
		}
		if cur.Type == html.TextNode {
			b.WriteString(cur.Data)
			b.WriteString(" ")
		}
		for c := cur.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(n)
	return b.String()
}

func extractDescription(root *html.Node, fallbackText string) string {
	if s := findMetaContent(root, "name", "description"); s != "" {
		return s
	}
	if s := findMetaContent(root, "property", "og:description"); s != "" {
		return s
	}
	if s := extractBetween(fallbackText, "Description", "Details"); s != "" {
		return s
	}
	if s := extractBetween(fallbackText, "Overview", "Details"); s != "" {
		return s
	}
	return fallbackText
}

func findMetaContent(root *html.Node, key, value string) string {
	var out string
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if out != "" {
			return
		}
		if n.Type == html.ElementNode && n.Data == "meta" {
			var hasKey bool
			var content string
			for _, a := range n.Attr {
				if strings.EqualFold(a.Key, key) && strings.EqualFold(strings.TrimSpace(a.Val), value) {
					hasKey = true
				}
				if strings.EqualFold(a.Key, "content") {
					content = strings.TrimSpace(a.Val)
				}
			}
			if hasKey && content != "" {
				out = content
				return
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(root)
	return out
}

func extractBetween(haystack, start, end string) string {
	hs := strings.ToLower(haystack)
	a := strings.Index(hs, strings.ToLower(start))
	if a < 0 {
		return ""
	}
	b := strings.Index(hs[a+len(start):], strings.ToLower(end))
	if b < 0 {
		return strings.TrimSpace(haystack[a+len(start):])
	}
	return strings.TrimSpace(haystack[a+len(start) : a+len(start)+b])
}

func inferAttackVector(text string) string {
	l := strings.ToLower(text)
	switch {
	case strings.Contains(l, "attack vector network"), strings.Contains(l, "remotely exploit : yes"), strings.Contains(l, "remote attacker"):
		return "remote"
	case strings.Contains(l, "local attacker"), strings.Contains(l, "local exploit"):
		return "local"
	default:
		return ""
	}
}

func inferVulnType(text string) string {
	l := strings.ToLower(text)
	switch {
	case strings.Contains(l, "remote code execution"), strings.Contains(l, "arbitrary code execution"):
		return "rce"
	case strings.Contains(l, "command injection"):
		return "command_injection"
	case strings.Contains(l, "sql injection"):
		return "sqli"
	case strings.Contains(l, "path traversal"):
		return "path_traversal"
	case strings.Contains(l, "use after free"):
		return "uaf"
	case strings.Contains(l, "out-of-bounds write"), strings.Contains(l, "heap buffer over-write"):
		return "oob_write"
	case strings.Contains(l, "out-of-bounds read"):
		return "oob_read"
	default:
		return "unknown"
	}
}

func inferProtocolsAndPorts(text string) ([]string, []int) {
	l := strings.ToLower(text)
	proto := map[string]struct{}{}
	ports := map[int]struct{}{}

	add := func(p string, ps ...int) {
		proto[p] = struct{}{}
		for _, port := range ps {
			ports[port] = struct{}{}
		}
	}

	if strings.Contains(l, "http") || strings.Contains(l, "https") || strings.Contains(l, "web") {
		add("http", 80, 443)
	}
	if strings.Contains(l, "ntp") {
		add("udp", 123)
	}
	if strings.Contains(l, "dns") {
		add("udp", 53)
	}
	if strings.Contains(l, "ssh") {
		add("ssh", 22)
	}
	if strings.Contains(l, "ftp") {
		add("ftp", 21)
	}
	if strings.Contains(l, "smtp") {
		add("smtp", 25, 587)
	}
	if strings.Contains(l, "rdp") {
		add("rdp", 3389)
	}
	if len(proto) == 0 {
		add("tcp", 80, 443)
	}

	ps := make([]string, 0, len(proto))
	for p := range proto {
		ps = append(ps, p)
	}
	sort.Strings(ps)

	portList := make([]int, 0, len(ports))
	for p := range ports {
		portList = append(portList, p)
	}
	sort.Ints(portList)
	return ps, portList
}

func inferVendorProduct(title, fullText string) (string, string) {
	// Common title format: "CVE-YYYY-NNNN - product/vendor description"
	parts := strings.SplitN(title, " - ", 2)
	if len(parts) == 2 {
		rest := strings.TrimSpace(parts[1])
		restLower := strings.ToLower(rest)
		if i := strings.Index(restLower, " in "); i > -1 {
			r := strings.TrimSpace(rest[i+4:])
			w := strings.Fields(r)
			if len(w) >= 2 {
				v, p := cleanToken(w[0]), cleanToken(w[1])
				if !isBadToken(v) && !isBadToken(p) {
					return v, p
				}
			}
		}
		wordParts := strings.Fields(rest)
		if len(wordParts) >= 2 {
			v := cleanToken(wordParts[0])
			p := cleanToken(wordParts[1])
			if !isGenericLeadToken(v) && !isBadToken(p) {
				return v, p
			}
		}
	}
	if v, p := vendorProductFromText(fullText); v != "" && p != "" {
		return v, p
	}
	return "", ""
}

func vendorProductFromText(fullText string) (string, string) {
	l := strings.ToLower(fullText)
	for _, marker := range []string{" vulnerability in ", " in ", " affects "} {
		idx := strings.Index(l, marker)
		if idx < 0 {
			continue
		}
		s := fullText[idx+len(marker):]
		w := strings.Fields(s)
		if len(w) >= 2 {
			v := cleanToken(w[0])
			p := cleanToken(w[1])
			if v != "" && p != "" && !isBadToken(v) && !isBadToken(p) {
				return v, p
			}
		}
	}
	return "", ""
}

func isGenericLeadToken(v string) bool {
	x := strings.ToLower(v)
	switch x {
	case "heap", "arbitrary", "an", "a", "out-of-bounds", "improper", "integer", "use", "path":
		return true
	default:
		return false
	}
}

func cleanToken(s string) string {
	s = strings.TrimSpace(s)
	s = strings.Trim(s, ".,;:()[]{}\"'")
	if i := strings.Index(s, ".This"); i > -1 {
		s = s[:i]
	}
	if i := strings.Index(s, ".This"); i > -1 {
		s = s[:i]
	}
	if i := strings.Index(s, "."); i > -1 && i > 0 {
		// Keep version-like values untouched, but strip sentence-joined words.
		if !versionStartRE.MatchString(s) {
			s = s[:i]
		}
	}
	return s
}

func isBadToken(s string) bool {
	x := strings.ToLower(strings.TrimSpace(s))
	switch x {
	case "", "the", "in", "this", "table", "cve":
		return true
	default:
		return false
	}
}

var versionCtxRE = regexp.MustCompile(`(?i)(before|through|prior to|affects|version|versions?)\s+([a-z]?\d+\.\d+(?:\.\d+)?(?:[-_]\d+)?)`)

func inferVersions(text string) []string {
	matches := versionCtxRE.FindAllStringSubmatch(text, -1)
	uniq := map[string]struct{}{}
	for _, m := range matches {
		if len(m) > 2 {
			uniq[strings.TrimSpace(m[2])] = struct{}{}
		}
	}
	out := make([]string, 0, len(uniq))
	for v := range uniq {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

func inferServiceFingerprints(product, vendor string, versions []string, protocols []string) []string {
	out := []string{}
	if product != "" {
		out = append(out, "product:"+strings.ToLower(product))
	}
	if vendor != "" {
		out = append(out, "vendor:"+strings.ToLower(vendor))
	}
	if len(versions) > 0 && product != "" {
		out = append(out, fmt.Sprintf("%s/%s", strings.ToLower(product), versions[0]))
	}
	for _, p := range protocols {
		out = append(out, "protocol:"+strings.ToLower(p))
	}
	return dedupStrings(out)
}

func dedupStrings(in []string) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(in))
	for _, item := range in {
		if _, ok := seen[item]; ok {
			continue
		}
		seen[item] = struct{}{}
		out = append(out, item)
	}
	return out
}

func extractReferences(root *html.Node) []string {
	out := []string{}
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode && n.Data == "a" {
			for _, a := range n.Attr {
				if a.Key == "href" {
					h := strings.TrimSpace(a.Val)
					if strings.HasPrefix(h, "http://") || strings.HasPrefix(h, "https://") {
						if strings.Contains(h, "cvefeed.io") ||
							strings.Contains(h, "twitter.com/cvefeedio") ||
							strings.Contains(h, "x.com/cvefeedio") ||
							strings.Contains(h, "splunkbase.splunk.com") ||
							strings.Contains(h, "chromewebstore.google.com") {
							continue
						}
						out = append(out, h)
					}
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(root)
	return dedupStrings(out)
}

