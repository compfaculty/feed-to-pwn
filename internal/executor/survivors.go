package executor

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strings"
)

// ParseMasscanJSONLines extracts host:port lines from masscan -oJ JSONL stdout.
func ParseMasscanJSONLines(stdout []byte) ([]string, error) {
	seen := map[string]struct{}{}
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(stdout))
	const maxLine = 64 << 20
	buf := make([]byte, 0, 64*1024)
	sc.Buffer(buf, maxLine)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var row struct {
			IP    string `json:"ip"`
			Ports []struct {
				Port int `json:"port"`
			} `json:"ports"`
		}
		if err := json.Unmarshal(line, &row); err != nil {
			continue
		}
		ip := strings.TrimSpace(row.IP)
		if ip == "" {
			continue
		}
		for _, p := range row.Ports {
			if p.Port <= 0 || p.Port > 65535 {
				continue
			}
			hp := hostPort(ip, p.Port)
			if _, ok := seen[hp]; ok {
				continue
			}
			seen[hp] = struct{}{}
			out = append(out, hp)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	sort.Strings(out)
	return out, nil
}

func hostPort(ip string, port int) string {
	if parsed := net.ParseIP(ip); parsed != nil && parsed.To4() == nil {
		return fmt.Sprintf("[%s]:%d", ip, port)
	}
	return fmt.Sprintf("%s:%d", ip, port)
}

// ParseHttpxJSONLines extracts url values from httpx -json stdout (one JSON object per line).
func ParseHttpxJSONLines(stdout []byte) ([]string, error) {
	seen := map[string]struct{}{}
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(stdout))
	buf := make([]byte, 0, 64*1024)
	sc.Buffer(buf, 64<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var row struct {
			URL string `json:"url"`
		}
		if err := json.Unmarshal(line, &row); err != nil {
			continue
		}
		u := strings.TrimSpace(row.URL)
		if u == "" {
			continue
		}
		if _, ok := seen[u]; ok {
			continue
		}
		seen[u] = struct{}{}
		out = append(out, u)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	sort.Strings(out)
	return out, nil
}

// NucleiTargetsFromHostPorts turns host:port lines into URLs suitable for nuclei -list.
func NucleiTargetsFromHostPorts(hostPorts []string) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, hp := range hostPorts {
		hp = strings.TrimSpace(hp)
		if hp == "" {
			continue
		}
		u := hostPortToURL(hp)
		if _, ok := seen[u]; ok {
			continue
		}
		seen[u] = struct{}{}
		out = append(out, u)
	}
	sort.Strings(out)
	return out
}

func hostPortToURL(hp string) string {
	if strings.Contains(hp, "://") {
		return hp
	}
	host, port, err := net.SplitHostPort(hp)
	if err != nil {
		return "http://" + hp
	}
	switch port {
	case "443":
		return "https://" + host
	case "80":
		return "http://" + host
	default:
		return "http://" + hp
	}
}

func mergeDedupe(a, b []string) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, s := range append(append([]string{}, a...), b...) {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}
