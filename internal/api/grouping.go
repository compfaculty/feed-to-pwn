package api

import (
	"slices"
	"strings"

	"feed-to-pwn/internal/storage"
)

// groupFindingsByToolAndCVE nests findings under tool then cve_id. Order within each
// bucket matches the input slice. Empty tool becomes "unknown".
func groupFindingsByToolAndCVE(findings []storage.Finding) map[string]map[string][]storage.Finding {
	out := make(map[string]map[string][]storage.Finding)
	for _, f := range findings {
		tool := strings.TrimSpace(f.Tool)
		if tool == "" {
			tool = "unknown"
		}
		cveID := f.CVEID
		if out[tool] == nil {
			out[tool] = make(map[string][]storage.Finding)
		}
		out[tool][cveID] = append(out[tool][cveID], f)
	}
	return out
}

// confirmedCVEIDsFromFindings returns unique CVE ids from confirmed findings only.
func confirmedCVEIDsFromFindings(findings []storage.Finding) []string {
	seen := make(map[string]struct{})
	for _, f := range findings {
		if !strings.EqualFold(strings.TrimSpace(f.Kind), "confirmed") {
			continue
		}
		id := strings.TrimSpace(f.CVEID)
		if id == "" {
			continue
		}
		seen[id] = struct{}{}
	}
	out := make([]string, 0, len(seen))
	for id := range seen {
		out = append(out, id)
	}
	slices.Sort(out)
	return out
}
