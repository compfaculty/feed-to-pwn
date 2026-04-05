package parser

import (
	"context"
	"path/filepath"
	"testing"

	"feed-to-pwn/internal/storage"
)

func TestCorrelateJobFindings_PortScansAndHttpxAndNmap(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "t.db")
	db, err := storage.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	st := storage.New(db)
	jobID := "job-test-1"

	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.AppendScanEvent(ctx, jobID, map[string]any{
		"event": "masscan_open",
		"cve_id": "CVE-2099-0001",
		"record": map[string]any{
			"ip":    "192.0.2.10",
			"ports": []map[string]int{{"port": 443}},
		},
	}))
	must(st.AppendScanEvent(ctx, jobID, map[string]any{
		"event": "rustscan_open",
		"cve_id": "CVE-2099-0001",
		"record": map[string]any{
			"ip":    "192.0.2.11",
			"ports": []int{22},
		},
	}))
	must(st.AppendScanEvent(ctx, jobID, map[string]any{
		"event": "httpx_probe",
		"cve_id": "CVE-2099-0001",
		"record": map[string]any{
			"url":         "https://192.0.2.10/",
			"status-code": 200,
			"title":       "ok",
		},
	}))
	must(st.AppendScanEvent(ctx, jobID, map[string]any{
		"event": "nmap_scan",
		"cve_id": "CVE-2099-0001",
		"xml": `<?xml version="1.0"?>
<nmaprun>
<host>
<address addr="192.0.2.20" addrtype="ipv4"/>
<ports>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH"/></port>
</ports>
</host>
</nmaprun>`,
	}))

	n, err := CorrelateJobFindings(ctx, st, jobID)
	if err != nil {
		t.Fatal(err)
	}
	if n != 4 {
		t.Fatalf("inserted=%d want 4", n)
	}
	rows, err := st.ListFindingsByCVE(ctx, "CVE-2099-0001", 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 4 {
		t.Fatalf("findings=%d", len(rows))
	}
	tools := map[string]int{}
	for _, r := range rows {
		tools[r.Tool]++
	}
	if tools["masscan"] != 1 || tools["rustscan"] != 1 || tools["httpx"] != 1 || tools["nmap"] != 1 {
		t.Fatalf("tool counts: %v", tools)
	}
}
