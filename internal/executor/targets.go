package executor

import (
	"os"
	"strings"
)

// ReadTargetsFile reads target lines (IPs, CIDRs, hostnames, optional host:port) from path.
// Blank lines and lines starting with # are skipped.
func ReadTargetsFile(path string) ([]string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	return out, nil
}
