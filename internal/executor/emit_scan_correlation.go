package executor

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"strconv"
	"strings"
)

// emitMasscanFamilyCorrelationEvents writes masscan_open / rustscan_open JSON lines for correlator ingestion.
// stdoutAll may contain masscan -oJ JSONL, merged cache JSONL, and/or RustScan -g greppable lines.
func emitMasscanFamilyCorrelationEvents(w io.Writer, cveID string, step int, stdoutAll []byte) {
	if w == nil || strings.TrimSpace(cveID) == "" {
		return
	}
	sc := bufio.NewScanner(bytes.NewReader(stdoutAll))
	buf := make([]byte, 0, 64*1024)
	sc.Buffer(buf, 64<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "{") {
			if raw := tryMasscanJSONLine(line); len(raw) > 0 {
				writeCorrelationEvent(w, map[string]any{
					"event":  "masscan_open",
					"cve_id": cveID,
					"step":   step,
					"record": json.RawMessage(raw),
				})
			}
			continue
		}
		if ip, ports, ok := parseRustscanGreppableLine(line); ok {
			writeCorrelationEvent(w, map[string]any{
				"event":  "rustscan_open",
				"cve_id": cveID,
				"step":   step,
				"record": map[string]any{"ip": ip, "ports": ports},
			})
		}
	}
}

func tryMasscanJSONLine(line string) []byte {
	var row struct {
		IP    string `json:"ip"`
		Ports []struct {
			Port int `json:"port"`
		} `json:"ports"`
	}
	if err := json.Unmarshal([]byte(line), &row); err != nil {
		return nil
	}
	if strings.TrimSpace(row.IP) == "" || len(row.Ports) == 0 {
		return nil
	}
	hasPort := false
	for _, p := range row.Ports {
		if p.Port > 0 && p.Port <= 65535 {
			hasPort = true
			break
		}
	}
	if !hasPort {
		return nil
	}
	return []byte(line)
}

func parseRustscanGreppableLine(line string) (ip string, ports []int, ok bool) {
	line = strings.TrimSpace(line)
	if line == "" || !strings.Contains(line, rustscanIPAndPortsSep) {
		return "", nil, false
	}
	parts := strings.SplitN(line, rustscanIPAndPortsSep, 2)
	if len(parts) != 2 {
		return "", nil, false
	}
	host := strings.TrimSpace(parts[0])
	if host == "" {
		return "", nil, false
	}
	rhs := strings.TrimSpace(parts[1])
	lbr := strings.IndexByte(rhs, '[')
	rbr := strings.LastIndexByte(rhs, ']')
	if lbr < 0 || rbr < 0 || rbr <= lbr {
		return "", nil, false
	}
	portsCSV := strings.TrimSpace(rhs[lbr+1 : rbr])
	if portsCSV == "" {
		return "", nil, false
	}
	for _, seg := range strings.Split(portsCSV, ",") {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			continue
		}
		p, err := strconv.Atoi(seg)
		if err != nil || p <= 0 || p > 65535 {
			continue
		}
		ports = append(ports, p)
	}
	if len(ports) == 0 {
		return "", nil, false
	}
	return host, ports, true
}

// emitHttpxCorrelationEvents writes httpx_probe lines (full httpx -json object per line in record).
func emitHttpxCorrelationEvents(w io.Writer, cveID string, step int, stdoutAll []byte) {
	if w == nil || strings.TrimSpace(cveID) == "" {
		return
	}
	sc := bufio.NewScanner(bytes.NewReader(stdoutAll))
	buf := make([]byte, 0, 64*1024)
	sc.Buffer(buf, 64<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 || line[0] != '{' {
			continue
		}
		var probe struct {
			URL string `json:"url"`
		}
		if json.Unmarshal(line, &probe) != nil || strings.TrimSpace(probe.URL) == "" {
			continue
		}
		var raw json.RawMessage
		if json.Unmarshal(line, &raw) != nil {
			continue
		}
		writeCorrelationEvent(w, map[string]any{
			"event":  "httpx_probe",
			"cve_id": cveID,
			"step":   step,
			"record": raw,
		})
	}
}

// emitNmapCorrelationEvents writes nmap_scan lines (one per XML document in stdout).
func emitNmapCorrelationEvents(w io.Writer, cveID string, step int, stdoutAll []byte) {
	if w == nil || strings.TrimSpace(cveID) == "" {
		return
	}
	for _, doc := range splitNmapXMLDocuments(stdoutAll) {
		doc = bytes.TrimSpace(doc)
		if len(doc) == 0 {
			continue
		}
		writeCorrelationEvent(w, map[string]any{
			"event":  "nmap_scan",
			"cve_id": cveID,
			"step":   step,
			"xml":    string(doc),
		})
	}
}

func splitNmapXMLDocuments(b []byte) [][]byte {
	b = bytes.TrimSpace(b)
	if len(b) == 0 {
		return nil
	}
	const pro = "<?xml"
	if !bytes.HasPrefix(b, []byte(pro)) {
		return [][]byte{b}
	}
	var docs [][]byte
	rest := b
	for len(bytes.TrimSpace(rest)) > 0 {
		rest = bytes.TrimSpace(rest)
		if !bytes.HasPrefix(rest, []byte(pro)) {
			break
		}
		next := bytes.Index(rest[len(pro):], []byte(pro))
		if next < 0 {
			docs = append(docs, rest)
			break
		}
		cut := len(pro) + next
		docs = append(docs, rest[:cut])
		rest = rest[cut:]
	}
	return docs
}

func writeCorrelationEvent(w io.Writer, v any) {
	if w == nil {
		return
	}
	b, err := json.Marshal(v)
	if err != nil {
		return
	}
	_, _ = w.Write(b)
	_, _ = w.Write([]byte("\n"))
}
