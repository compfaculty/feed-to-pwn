package parser

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// NucleiMatch is a minimal subset of nuclei -json output.
// We keep this permissive to tolerate format drift.
type NucleiMatch struct {
	TemplateID  string `json:"template-id"`
	MatcherName string `json:"matcher-name"`
	MatchedAt   string `json:"matched-at"`
	Host        string `json:"host"`
	IP          string `json:"ip"`
	Port        int    `json:"port"`
	Info        struct {
		Severity string `json:"severity"`
	} `json:"info"`
}

func canonIP(s string) string {
	s = strings.TrimSpace(s)
	if ip := net.ParseIP(s); ip != nil {
		return ip.String()
	}
	return s
}

func targetFromMatch(m NucleiMatch) string {
	for _, c := range []string{m.MatchedAt, m.Host} {
		c = strings.TrimSpace(c)
		if c != "" {
			return c
		}
	}
	return ""
}

// FillHostPort tries to derive ip/port from MatchedAt/Host when nuclei doesn't provide them.
func FillHostPort(m *NucleiMatch) {
	if m == nil {
		return
	}
	if strings.TrimSpace(m.IP) != "" && m.Port > 0 {
		m.IP = canonIP(m.IP)
		return
	}
	t := targetFromMatch(*m)
	if t == "" {
		return
	}
	if strings.Contains(t, "://") {
		if u, err := url.Parse(t); err == nil {
			if m.IP == "" {
				m.IP = canonIP(u.Hostname())
			}
			if m.Port <= 0 {
				if p := u.Port(); p != "" {
					if n, err := strconv.Atoi(p); err == nil {
						m.Port = n
					}
				} else if u.Scheme == "https" {
					m.Port = 443
				} else if u.Scheme == "http" {
					m.Port = 80
				}
			}
			return
		}
	}
	host := t
	port := 0
	if h, p, err := net.SplitHostPort(t); err == nil {
		host = h
		if n, err := strconv.Atoi(p); err == nil {
			port = n
		}
	}
	if m.IP == "" {
		m.IP = canonIP(host)
	}
	if m.Port <= 0 && port > 0 {
		m.Port = port
	}
}

type nucleiMatchEvent struct {
	Event string          `json:"event"`
	CVEID string          `json:"cve_id"`
	Match json.RawMessage `json:"match"`
}

func ParseNucleiMatchEvent(b []byte) (cveID string, match NucleiMatch, evidence json.RawMessage, ok bool, err error) {
	var ev nucleiMatchEvent
	if e := json.Unmarshal(b, &ev); e != nil {
		return "", NucleiMatch{}, nil, false, nil
	}
	if strings.TrimSpace(ev.Event) != "nuclei_match" {
		return "", NucleiMatch{}, nil, false, nil
	}
	if strings.TrimSpace(ev.CVEID) == "" {
		return "", NucleiMatch{}, nil, false, fmt.Errorf("nuclei_match missing cve_id")
	}
	if len(ev.Match) == 0 {
		return "", NucleiMatch{}, nil, false, fmt.Errorf("nuclei_match missing match payload")
	}
	var m NucleiMatch
	if e := json.Unmarshal(ev.Match, &m); e != nil {
		return "", NucleiMatch{}, nil, false, fmt.Errorf("parse nuclei match: %w", e)
	}
	FillHostPort(&m)
	return strings.TrimSpace(ev.CVEID), m, ev.Match, true, nil
}

