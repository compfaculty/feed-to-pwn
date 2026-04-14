package parser

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"feed-to-pwn/internal/storage"
)

func correlateNucleiMatch(ctx context.Context, st *storage.Store, jobID string, raw []byte, state *jobCorrelateState) (int, error) {
	cveID, match, evidence, ok, pErr := ParseNucleiMatchEvent(raw)
	if pErr != nil {
		return 0, pErr
	}
	if !ok {
		return 0, nil
	}
	passes, err := nucleiMatchPassesGate(ctx, st, cveID, &match, state)
	if err != nil {
		return 0, err
	}
	if !passes {
		return 0, nil
	}
	f := storage.Finding{
		JobID:       jobID,
		CVEID:       cveID,
		Kind:        "confirmed",
		IP:          match.IP,
		Port:        match.Port,
		Target:      strings.TrimSpace(targetFromMatch(match)),
		Tool:        "nuclei",
		TemplateID:  strings.TrimSpace(match.TemplateID),
		MatcherName: strings.TrimSpace(match.MatcherName),
		Severity:    strings.TrimSpace(match.Info.Severity),
		Evidence:    json.RawMessage(evidence),
	}
	if err := st.UpsertFinding(ctx, f); err != nil {
		return 0, err
	}
	return 1, nil
}

func correlateMasscanOpen(ctx context.Context, st *storage.Store, jobID string, raw []byte) (int, error) {
	var ev struct {
		CVEID  string          `json:"cve_id"`
		Record json.RawMessage `json:"record"`
	}
	if err := json.Unmarshal(raw, &ev); err != nil {
		return 0, nil
	}
	cveID := strings.TrimSpace(ev.CVEID)
	if cveID == "" {
		return 0, fmt.Errorf("masscan_open missing cve_id")
	}
	var row struct {
		IP    string `json:"ip"`
		Ports []struct {
			Port int `json:"port"`
		} `json:"ports"`
	}
	if err := json.Unmarshal(ev.Record, &row); err != nil {
		return 0, fmt.Errorf("masscan_open record: %w", err)
	}
	ip := strings.TrimSpace(row.IP)
	if ip == "" {
		return 0, nil
	}
	ip = canonIP(ip)
	inserted := 0
	for _, p := range row.Ports {
		if p.Port <= 0 || p.Port > 65535 {
			continue
		}
		target := formatHostPort(ip, p.Port)
		f := storage.Finding{
			JobID:       jobID,
			CVEID:       cveID,
			Kind:        "context",
			IP:          ip,
			Port:        p.Port,
			Target:      target,
			Tool:        "masscan",
			MatcherName: "open_port",
			Severity:    "info",
			Evidence:    json.RawMessage(ev.Record),
		}
		if err := st.UpsertFinding(ctx, f); err != nil {
			return inserted, err
		}
		inserted++
	}
	return inserted, nil
}

func correlateRustscanOpen(ctx context.Context, st *storage.Store, jobID string, raw []byte) (int, error) {
	var ev struct {
		CVEID  string `json:"cve_id"`
		Record struct {
			IP    string `json:"ip"`
			Ports []int  `json:"ports"`
		} `json:"record"`
	}
	if err := json.Unmarshal(raw, &ev); err != nil {
		return 0, nil
	}
	cveID := strings.TrimSpace(ev.CVEID)
	if cveID == "" {
		return 0, fmt.Errorf("rustscan_open missing cve_id")
	}
	ip := strings.TrimSpace(ev.Record.IP)
	if ip == "" {
		return 0, nil
	}
	ip = canonIP(ip)
	inserted := 0
	for _, port := range ev.Record.Ports {
		if port <= 0 || port > 65535 {
			continue
		}
		target := formatHostPort(ip, port)
		f := storage.Finding{
			JobID:       jobID,
			CVEID:       cveID,
			Kind:        "context",
			IP:          ip,
			Port:        port,
			Target:      target,
			Tool:        "rustscan",
			MatcherName: "open_port",
			Severity:    "info",
			Evidence:    json.RawMessage(raw),
		}
		if err := st.UpsertFinding(ctx, f); err != nil {
			return inserted, err
		}
		inserted++
	}
	return inserted, nil
}

func correlateHttpxProbe(ctx context.Context, st *storage.Store, jobID string, raw []byte) (int, error) {
	var ev struct {
		CVEID  string          `json:"cve_id"`
		Record json.RawMessage `json:"record"`
	}
	if err := json.Unmarshal(raw, &ev); err != nil {
		return 0, nil
	}
	cveID := strings.TrimSpace(ev.CVEID)
	if cveID == "" {
		return 0, fmt.Errorf("httpx_probe missing cve_id")
	}
	var rec struct {
		URL        string   `json:"url"`
		IP         string   `json:"ip"`
		Port       string   `json:"port"`
		Title      string   `json:"title"`
		Server     string   `json:"server"`
		StatusCode int      `json:"status-code"`
		Tech       []string `json:"tech"`
	}
	if err := json.Unmarshal(ev.Record, &rec); err != nil {
		return 0, fmt.Errorf("httpx_probe record: %w", err)
	}
	u := strings.TrimSpace(rec.URL)
	if u == "" {
		return 0, nil
	}
	ipStr, portNum := httpxHostPort(rec.IP, rec.Port, u)
	f := storage.Finding{
		JobID:       jobID,
		CVEID:       cveID,
		Kind:        "context",
		IP:          ipStr,
		Port:        portNum,
		Target:      u,
		Tool:        "httpx",
		MatcherName: "http_probe",
		Severity:    "info",
		Evidence:    json.RawMessage(ev.Record),
	}
	if err := st.UpsertFinding(ctx, f); err != nil {
		return 0, err
	}
	return 1, nil
}

func httpxHostPort(jsonIP, jsonPort, rawURL string) (ip string, port int) {
	jsonIP = strings.TrimSpace(jsonIP)
	jsonPort = strings.TrimSpace(jsonPort)
	if jsonIP != "" {
		ip = canonIP(jsonIP)
	}
	if jsonPort != "" {
		if n, err := strconv.Atoi(jsonPort); err == nil && n > 0 && n <= 65535 {
			port = n
		}
	}
	if ip != "" && port > 0 {
		return ip, port
	}
	pu, err := url.Parse(rawURL)
	if err != nil {
		return ip, port
	}
	if ip == "" {
		ip = canonIP(pu.Hostname())
	}
	if port <= 0 {
		if ps := pu.Port(); ps != "" {
			if n, err := strconv.Atoi(ps); err == nil {
				port = n
			}
		}
		if port <= 0 {
			switch strings.ToLower(pu.Scheme) {
			case "https":
				port = 443
			case "http":
				port = 80
			}
		}
	}
	return ip, port
}

func correlateNmapScan(ctx context.Context, st *storage.Store, jobID string, raw []byte) (int, error) {
	var ev struct {
		CVEID string `json:"cve_id"`
		XML   string `json:"xml"`
	}
	if err := json.Unmarshal(raw, &ev); err != nil {
		return 0, nil
	}
	cveID := strings.TrimSpace(ev.CVEID)
	if cveID == "" {
		return 0, fmt.Errorf("nmap_scan missing cve_id")
	}
	xmlStr := strings.TrimSpace(ev.XML)
	if xmlStr == "" {
		return 0, nil
	}
	var run nmapXMLRun
	if err := xml.Unmarshal([]byte(xmlStr), &run); err != nil {
		return 0, fmt.Errorf("nmap_scan xml: %w", err)
	}
	inserted := 0
	for _, h := range run.Hosts {
		ip := pickNmapAddress(h.Addresses)
		if ip == "" {
			continue
		}
		ip = canonIP(ip)
		for _, p := range h.Ports.Ports {
			pstate := strings.ToLower(strings.TrimSpace(p.State.State))
			if pstate != "open" && pstate != "open|filtered" {
				continue
			}
			portNum, err := strconv.Atoi(strings.TrimSpace(p.PortID))
			if err != nil || portNum <= 0 || portNum > 65535 {
				continue
			}
			target := formatHostPort(ip, portNum)
			matcher := strings.TrimSpace(p.Service.Name)
			if matcher == "" {
				matcher = "open"
			}
			evidence, _ := json.Marshal(map[string]any{
				"protocol":    strings.TrimSpace(p.Protocol),
				"port":        portNum,
				"service":     strings.TrimSpace(p.Service.Name),
				"product":     strings.TrimSpace(p.Service.Product),
				"version":     strings.TrimSpace(p.Service.Version),
				"extrainfo":   strings.TrimSpace(p.Service.Extrainfo),
				"state":       strings.TrimSpace(p.State.State),
				"xml_excerpt": truncateRunes(xmlStr, 4096),
			})
			f := storage.Finding{
				JobID:       jobID,
				CVEID:       cveID,
				Kind:        "context",
				IP:          ip,
				Port:        portNum,
				Target:      target,
				Tool:        "nmap",
				MatcherName: matcher,
				Severity:    "info",
				Evidence:    evidence,
			}
			if err := st.UpsertFinding(ctx, f); err != nil {
				return inserted, err
			}
			inserted++
			for _, vf := range vulscanFindingsForPort(jobID, cveID, ip, portNum, p, xmlStr) {
				if err := st.UpsertFinding(ctx, vf); err != nil {
					return inserted, err
				}
				inserted++
			}
		}
	}
	return inserted, nil
}

func truncateRunes(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "…"
}

type nmapXMLRun struct {
	Hosts []nmapXMLHost `xml:"host"`
}

type nmapXMLHost struct {
	Addresses []nmapXMLAddr `xml:"address"`
	Ports     nmapXMLPorts  `xml:"ports"`
}

type nmapXMLAddr struct {
	Addr string `xml:"addr,attr"`
	Type string `xml:"addrtype,attr"`
}

type nmapXMLPorts struct {
	Ports []nmapXMLPort `xml:"port"`
}

type nmapXMLPort struct {
	Protocol string `xml:"protocol,attr"`
	PortID   string `xml:"portid,attr"`
	State    struct {
		State string `xml:"state,attr"`
	} `xml:"state"`
	Service struct {
		Name      string `xml:"name,attr"`
		Product   string `xml:"product,attr"`
		Version   string `xml:"version,attr"`
		Extrainfo string `xml:"extrainfo,attr"`
	} `xml:"service"`
	Scripts []nmapXMLScript `xml:"script"`
}

type nmapXMLScript struct {
	ID     string `xml:"id,attr"`
	Output string `xml:"output,attr"`
}

func pickNmapAddress(addrs []nmapXMLAddr) string {
	var v6 string
	for _, a := range addrs {
		t := strings.ToLower(strings.TrimSpace(a.Type))
		addr := strings.TrimSpace(a.Addr)
		if addr == "" {
			continue
		}
		if t == "ipv4" {
			return addr
		}
		if t == "ipv6" && v6 == "" {
			v6 = addr
		}
	}
	if v6 != "" {
		return v6
	}
	if len(addrs) > 0 {
		return strings.TrimSpace(addrs[0].Addr)
	}
	return ""
}

func formatHostPort(ip string, port int) string {
	if parsed := net.ParseIP(ip); parsed != nil && parsed.To4() == nil {
		return fmt.Sprintf("[%s]:%d", ip, port)
	}
	return fmt.Sprintf("%s:%d", ip, port)
}

var vulscanCVERe = regexp.MustCompile(`(?i)\bCVE-\d{4}-\d{4,7}\b`)

func vulscanFindingsForPort(jobID, defaultCVE, ip string, port int, p nmapXMLPort, xmlStr string) []storage.Finding {
	var out []storage.Finding
	for _, sc := range p.Scripts {
		sid := strings.ToLower(strings.TrimSpace(sc.ID))
		if !strings.Contains(sid, "vulscan") {
			continue
		}
		output := strings.TrimSpace(sc.Output)
		if output == "" {
			continue
		}
		lines := strings.Split(output, "\n")
		for _, ln := range lines {
			line := strings.TrimSpace(ln)
			if line == "" {
				continue
			}
			candidateID, title := parseVulscanLine(line)
			cveID := strings.TrimSpace(defaultCVE)
			if c := vulscanCVERe.FindString(strings.ToUpper(candidateID + " " + title)); c != "" {
				cveID = strings.ToUpper(c)
			}
			if cveID == "" {
				continue
			}
			matcher := strings.TrimSpace(candidateID)
			if matcher == "" {
				matcher = "vulscan_candidate"
			}
			ev, _ := json.Marshal(map[string]any{
				"source":          "vulscan",
				"script_id":       sc.ID,
				"candidate_id":    candidateID,
				"candidate_title": title,
				"line":            line,
				"protocol":        strings.TrimSpace(p.Protocol),
				"port":            port,
				"service":         strings.TrimSpace(p.Service.Name),
				"product":         strings.TrimSpace(p.Service.Product),
				"version":         strings.TrimSpace(p.Service.Version),
				"xml_excerpt":     truncateRunes(xmlStr, 4096),
			})
			out = append(out, storage.Finding{
				JobID:       jobID,
				CVEID:       cveID,
				Kind:        "context",
				IP:          ip,
				Port:        port,
				Target:      formatHostPort(ip, port),
				Tool:        "vulscan",
				TemplateID:  "vulscan/vulscan.nse",
				MatcherName: matcher,
				Severity:    "info",
				Evidence:    ev,
			})
		}
	}
	return out
}

func parseVulscanLine(line string) (id, title string) {
	line = strings.TrimSpace(line)
	if line == "" {
		return "", ""
	}
	if strings.HasPrefix(line, "[") {
		if end := strings.Index(line, "]"); end > 1 {
			id = strings.TrimSpace(line[1:end])
			title = strings.TrimSpace(line[end+1:])
			return id, title
		}
	}
	return "", line
}
