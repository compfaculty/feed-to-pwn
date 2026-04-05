package executor

import (
	"log"
	"sort"
	"strconv"
	"strings"
)

// portsByIPFromHostPorts groups host:port lines (and bracketed IPv6) into sorted unique ports per IP.
func portsByIPFromHostPorts(lines []string) map[string][]int {
	m := make(map[string][]int)
	for _, line := range lines {
		ip, port, ok := splitSurvivorHostPort(line)
		if !ok {
			continue
		}
		m[ip] = append(m[ip], port)
	}
	for ip, ports := range m {
		sort.Ints(ports)
		out := ports[:0]
		for i, p := range ports {
			if i > 0 && p == ports[i-1] {
				continue
			}
			out = append(out, p)
		}
		m[ip] = out
	}
	return m
}

func logVerboseStepFingerprint(lg *log.Logger, cveID string, stepIdx int, tool string, surviving, next []string, maxLines int) {
	if lg == nil {
		return
	}
	t := strings.ToLower(strings.TrimSpace(tool))
	switch t {
	case "masscan":
		logVerboseMasscan(lg, cveID, stepIdx, surviving, next, maxLines)
	case "httpx":
		logVerboseHttpx(lg, cveID, stepIdx, next, maxLines)
	case "nmap":
		logVerboseNmap(lg, cveID, stepIdx, surviving, next, maxLines)
	}
}

func logVerboseMasscan(lg *log.Logger, cveID string, stepIdx int, surviving, next []string, maxLines int) {
	var ips []string
	seen := map[string]struct{}{}
	opaque := 0
	for _, line := range surviving {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		ip, ok := targetLineIP(line)
		if !ok {
			opaque++
			continue
		}
		if _, dup := seen[ip]; dup {
			continue
		}
		seen[ip] = struct{}{}
		ips = append(ips, ip)
	}
	byIP := portsByIPFromHostPorts(next)
	logged := 0
	for _, ip := range ips {
		if logged >= maxLines {
			lg.Printf("verbose_fingerprint cve=%s step=%d tool=masscan truncated_more_ips=%d", cveID, stepIdx, len(ips)-logged)
			break
		}
		ports := byIP[ip]
		if len(ports) == 0 {
			lg.Printf("verbose_fingerprint cve=%s step=%d tool=masscan ip=%s open_ports=none", cveID, stepIdx, ip)
		} else {
			ps := make([]string, len(ports))
			for i, p := range ports {
				ps[i] = strconv.Itoa(p)
			}
			lg.Printf("verbose_fingerprint cve=%s step=%d tool=masscan ip=%s open_ports=%s", cveID, stepIdx, ip, strings.Join(ps, ","))
		}
		logged++
	}
	if opaque > 0 {
		lg.Printf("verbose_fingerprint cve=%s step=%d tool=masscan non_ip_target_lines=%d", cveID, stepIdx, opaque)
	}
}

func logVerboseHttpx(lg *log.Logger, cveID string, stepIdx int, next []string, maxLines int) {
	for i, u := range next {
		if i >= maxLines {
			lg.Printf("verbose_fingerprint cve=%s step=%d tool=httpx truncated_more_urls=%d", cveID, stepIdx, len(next)-maxLines)
			return
		}
		lg.Printf("verbose_fingerprint cve=%s step=%d tool=httpx url=%s", cveID, stepIdx, u)
	}
}

func logVerboseNmap(lg *log.Logger, cveID string, stepIdx int, surviving, next []string, maxLines int) {
	sampleN := 5
	if maxLines < sampleN {
		sampleN = maxLines
	}
	var b strings.Builder
	for i, s := range next {
		if i >= sampleN {
			break
		}
		if b.Len() > 0 {
			b.WriteString(",")
		}
		b.WriteString(s)
	}
	lg.Printf("verbose_fingerprint cve=%s step=%d tool=nmap survivors_in=%d survivors_out=%d sample=%s",
		cveID, stepIdx, len(surviving), len(next), b.String())
}
