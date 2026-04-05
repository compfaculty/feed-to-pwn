package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

// ServiceSnapshot is one cached (ip, port) fingerprint row used to skip probes within TTL.
type ServiceSnapshot struct {
	IP           string
	Port         int
	URL          string
	Title        string
	Server       string
	MetadataJSON string
}

// ServiceCache is optional per-(ip,port) storage consulted by ExecutePlan for masscan/httpx stages.
type ServiceCache interface {
	GetFresh(ctx context.Context, ip string, ports []int) (map[int]ServiceSnapshot, []int, error)
	Put(ctx context.Context, snap ServiceSnapshot) error
}

func masscanSyntheticJSON(ip string, ports []int) []byte {
	type portRec struct {
		Port  int    `json:"port"`
		Proto string `json:"proto"`
	}
	ps := make([]portRec, 0, len(ports))
	for _, p := range ports {
		ps = append(ps, portRec{Port: p, Proto: "tcp"})
	}
	row := struct {
		IP    string    `json:"ip"`
		Ports []portRec `json:"ports"`
	}{IP: ip, Ports: ps}
	b, _ := json.Marshal(row)
	return b
}

// targetLineIP returns canonical IP for cache lookup, ok=false if line should not use cache (CIDR, host-only, etc.).
func targetLineIP(line string) (ip string, ok bool) {
	line = strings.TrimSpace(line)
	if line == "" || strings.Contains(line, "/") {
		return "", false
	}
	if strings.Contains(line, ":") {
		host, _, err := net.SplitHostPort(line)
		if err == nil {
			if p := net.ParseIP(host); p != nil {
				return p.String(), true
			}
			return "", false
		}
	}
	if p := net.ParseIP(line); p != nil {
		return p.String(), true
	}
	return "", false
}

func partitionMasscanTargets(ctx context.Context, lines []string, ports []int, cache ServiceCache) (cold []string, synth [][]byte) {
	if cache == nil || len(ports) == 0 {
		return lines, nil
	}
	for _, line := range lines {
		ip, ipOK := targetLineIP(line)
		if !ipOK {
			cold = append(cold, line)
			continue
		}
		fresh, missing, err := cache.GetFresh(ctx, ip, ports)
		if err != nil || len(missing) > 0 {
			cold = append(cold, line)
			continue
		}
		var ps []int
		for p := range fresh {
			ps = append(ps, p)
		}
		sort.Ints(ps)
		synth = append(synth, masscanSyntheticJSON(ip, ps))
	}
	return cold, synth
}

func mergeMasscanStdout(synth [][]byte, live []byte) []byte {
	var parts [][]byte
	for _, s := range synth {
		if len(s) > 0 {
			parts = append(parts, bytes.TrimSpace(s))
		}
	}
	live = bytes.TrimSpace(live)
	if len(live) > 0 {
		parts = append(parts, live)
	}
	return bytes.Join(parts, []byte("\n"))
}

func splitSurvivorHostPort(hp string) (ip string, port int, ok bool) {
	hp = strings.TrimSpace(hp)
	if hp == "" {
		return "", 0, false
	}
	host, portStr, err := net.SplitHostPort(hp)
	if err != nil {
		return "", 0, false
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p <= 0 {
		return "", 0, false
	}
	if h := net.ParseIP(host); h != nil {
		return h.String(), p, true
	}
	return "", 0, false
}

func partitionHttpxTargets(ctx context.Context, survivors []string, cache ServiceCache) (forProbe []string, cachedURLs []string) {
	if cache == nil {
		return survivors, nil
	}
	for _, hp := range survivors {
		ip, port, ok := splitSurvivorHostPort(hp)
		if !ok {
			forProbe = append(forProbe, hp)
			continue
		}
		fresh, missing, err := cache.GetFresh(ctx, ip, []int{port})
		if err != nil || len(missing) > 0 {
			forProbe = append(forProbe, hp)
			continue
		}
		sn := fresh[port]
		if strings.TrimSpace(sn.URL) != "" {
			cachedURLs = append(cachedURLs, sn.URL)
		} else {
			forProbe = append(forProbe, hp)
		}
	}
	return forProbe, cachedURLs
}

func mergeURLDedupe(a, b []string) []string {
	seen := make(map[string]struct{})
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

// PutHttpxJSONLinesToCache parses JSONL stdout and upserts cache rows.
func PutHttpxJSONLinesToCache(ctx context.Context, cache ServiceCache, stdout []byte) error {
	if cache == nil || len(bytes.TrimSpace(stdout)) == 0 {
		return nil
	}
	for _, line := range bytes.Split(stdout, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		var row struct {
			URL    string `json:"url"`
			Title  string `json:"title"`
			Server string `json:"server"`
		}
		if err := json.Unmarshal(line, &row); err != nil {
			continue
		}
		u, err := url.Parse(row.URL)
		if err != nil {
			continue
		}
		host := u.Hostname()
		portStr := u.Port()
		if portStr == "" {
			if u.Scheme == "https" {
				portStr = "443"
			} else {
				portStr = "80"
			}
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port <= 0 {
			continue
		}
		ip := net.ParseIP(host)
		if ip == nil {
			continue
		}
		snap := ServiceSnapshot{
			IP:           ip.String(),
			Port:         port,
			URL:          row.URL,
			Title:        row.Title,
			Server:       row.Server,
			MetadataJSON: string(line),
		}
		if err := cache.Put(ctx, snap); err != nil {
			return err
		}
	}
	return nil
}
