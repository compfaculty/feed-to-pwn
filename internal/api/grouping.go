package api

import (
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
