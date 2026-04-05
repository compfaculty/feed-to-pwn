package executor

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestSplitNmapXMLDocuments(t *testing.T) {
	docs := splitNmapXMLDocuments([]byte(`<?xml version="1.0"?><nmaprun></nmaprun>`))
	if len(docs) != 1 {
		t.Fatalf("got %d docs", len(docs))
	}
	two := []byte(`<?xml version="1.0"?><nmaprun>a</nmaprun>
<?xml version="1.0"?><nmaprun>b</nmaprun>`)
	d2 := splitNmapXMLDocuments(two)
	if len(d2) != 2 {
		t.Fatalf("got %d docs", len(d2))
	}
}

func TestEmitMasscanFamilyCorrelationEvents(t *testing.T) {
	var buf bytes.Buffer
	stdout := `{"ip":"192.0.2.1","ports":[{"port":80}]}
192.0.2.2 -> [443]
`
	emitMasscanFamilyCorrelationEvents(&buf, "CVE-2099-1", 0, []byte(stdout))
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("want 2 lines, got %d: %q", len(lines), buf.String())
	}
	var a, b map[string]any
	_ = json.Unmarshal([]byte(lines[0]), &a)
	_ = json.Unmarshal([]byte(lines[1]), &b)
	if a["event"] != "masscan_open" || b["event"] != "rustscan_open" {
		t.Fatalf("events: %#v %#v", a["event"], b["event"])
	}
}

func TestEmitHttpxCorrelationEvents(t *testing.T) {
	var buf bytes.Buffer
	raw := `{"url":"https://example.com/x","status-code":200}
not json
`
	emitHttpxCorrelationEvents(&buf, "CVE-2099-1", 1, []byte(raw))
	var ev map[string]any
	if err := json.Unmarshal(buf.Bytes(), &ev); err != nil {
		t.Fatal(err)
	}
	if ev["event"] != "httpx_probe" {
		t.Fatalf("%v", ev)
	}
}
