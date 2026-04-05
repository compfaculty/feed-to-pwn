package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"feed-to-pwn/internal/storage"
)

func TestHealth(t *testing.T) {
	ctx := context.Background()
	db, err := storage.Open(ctx, t.TempDir()+"/a.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	st := storage.New(db)

	s := &Server{Store: st, HostTTL: time.Hour}
	ts := httptest.NewServer(s.NewMux())
	defer ts.Close()

	res, err := http.Get(ts.URL + "/health")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status %d", res.StatusCode)
	}
}

func TestFindingsEndpoints(t *testing.T) {
	ctx := context.Background()
	db, err := storage.Open(ctx, t.TempDir()+"/a.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	st := storage.New(db)

	// Seed a finding.
	if err := st.UpsertFinding(ctx, storage.Finding{
		JobID:      "job1",
		CVEID:      "CVE-2099-0001",
		IP:         "10.0.0.1",
		Port:       443,
		Target:     "https://10.0.0.1",
		Tool:       "nuclei",
		TemplateID: "cves/2099/CVE-2099-0001.yaml",
		Severity:   "high",
		Evidence:   json.RawMessage(`{"template-id":"cves/2099/CVE-2099-0001.yaml","matched-at":"https://10.0.0.1"}`),
	}); err != nil {
		t.Fatal(err)
	}

	s := &Server{Store: st, HostTTL: time.Hour}
	ts := httptest.NewServer(s.NewMux())
	defer ts.Close()

	// By IP.
	res, err := http.Get(ts.URL + "/api/v1/findings?ip=10.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status %d", res.StatusCode)
	}
	b, _ := io.ReadAll(res.Body)
	var parsed map[string]any
	if err := json.Unmarshal(b, &parsed); err != nil {
		t.Fatalf("bad json: %v", err)
	}
	if _, ok := parsed["items"]; !ok {
		t.Fatalf("missing items: %s", string(b))
	}

	// By CVE.
	res2, err := http.Get(ts.URL + "/api/v1/cves/CVE-2099-0001/findings")
	if err != nil {
		t.Fatal(err)
	}
	defer res2.Body.Close()
	if res2.StatusCode != http.StatusOK {
		t.Fatalf("status %d", res2.StatusCode)
	}
}

func TestHostsAndScanJobs(t *testing.T) {
	ctx := context.Background()
	db, err := storage.Open(ctx, t.TempDir()+"/a.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	st := storage.New(db)

	if err := st.UpsertHostService(ctx, "10.0.0.2", 443, "tcp", "Test", "nginx", "https://10.0.0.2", "{}"); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertFinding(ctx, storage.Finding{
		JobID:      "jobz",
		CVEID:      "CVE-2099-0002",
		IP:         "10.0.0.2",
		Port:       443,
		Target:     "https://10.0.0.2",
		Tool:       "nuclei",
		TemplateID: "x",
		Severity:   "medium",
		Evidence:   json.RawMessage(`{}`),
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateScanJob(ctx, "jid1", "pending", `{}`); err != nil {
		t.Fatal(err)
	}

	s := &Server{Store: st, HostTTL: time.Hour}
	ts := httptest.NewServer(s.NewMux())
	defer ts.Close()

	res, err := http.Get(ts.URL + "/api/v1/hosts?limit=10&offset=0")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("hosts status %d", res.StatusCode)
	}
	var hosts map[string]any
	if err := json.NewDecoder(res.Body).Decode(&hosts); err != nil {
		t.Fatal(err)
	}
	items, _ := hosts["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("want 1 host row, got %d", len(items))
	}

	res2, err := http.Get(ts.URL + "/api/v1/scan-jobs?limit=5")
	if err != nil {
		t.Fatal(err)
	}
	defer res2.Body.Close()
	if res2.StatusCode != http.StatusOK {
		t.Fatalf("scan-jobs status %d", res2.StatusCode)
	}
	var sj map[string]any
	if err := json.NewDecoder(res2.Body).Decode(&sj); err != nil {
		t.Fatal(err)
	}
	jitems, _ := sj["items"].([]any)
	if len(jitems) != 1 {
		t.Fatalf("want 1 job, got %d", len(jitems))
	}
}

func TestSearchIPFindingsGrouped(t *testing.T) {
	ctx := context.Background()
	db, err := storage.Open(ctx, t.TempDir()+"/searchip.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	st := storage.New(db)

	const ip = "10.0.0.50"
	seed := []storage.Finding{
		{JobID: "sj1", CVEID: "CVE-2099-0001", IP: ip, Port: 443, Target: "https://" + ip, Tool: "nuclei", Evidence: json.RawMessage(`{}`)},
		{JobID: "sj2", CVEID: "CVE-2099-0001", IP: ip, Port: 80, Target: "http://" + ip, Tool: "nuclei", Evidence: json.RawMessage(`{}`)},
		{JobID: "sj3", CVEID: "CVE-2099-0002", IP: ip, Port: 443, Target: "https://" + ip, Tool: "httpx", Evidence: json.RawMessage(`{}`)},
	}
	for _, f := range seed {
		if err := st.UpsertFinding(ctx, f); err != nil {
			t.Fatal(err)
		}
	}

	s := &Server{Store: st, HostTTL: time.Hour}
	ts := httptest.NewServer(s.NewMux())
	defer ts.Close()

	res, err := http.Get(ts.URL + "/api/v1/search/ip?value=" + ip)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status %d", res.StatusCode)
	}
	var parsed map[string]any
	if err := json.NewDecoder(res.Body).Decode(&parsed); err != nil {
		t.Fatal(err)
	}
	findings, _ := parsed["findings"].([]any)
	if len(findings) != 3 {
		t.Fatalf("findings: want 3 items, got %d", len(findings))
	}
	fg, ok := parsed["findings_grouped"].(map[string]any)
	if !ok || fg == nil {
		t.Fatalf("missing findings_grouped object: %#v", parsed["findings_grouped"])
	}
	nuclei, ok := fg["nuclei"].(map[string]any)
	if !ok {
		t.Fatalf("missing nuclei group: %#v", fg)
	}
	n1, _ := nuclei["CVE-2099-0001"].([]any)
	if len(n1) != 2 {
		t.Fatalf("nuclei/CVE-2099-0001: want 2, got %d", len(n1))
	}
	hx, ok := fg["httpx"].(map[string]any)
	if !ok {
		t.Fatalf("missing httpx group: %#v", fg)
	}
	h2, _ := hx["CVE-2099-0002"].([]any)
	if len(h2) != 1 {
		t.Fatalf("httpx/CVE-2099-0002: want 1, got %d", len(h2))
	}
	var nested int
	for _, tv := range fg {
		byCVE, _ := tv.(map[string]any)
		for _, arr := range byCVE {
			list, _ := arr.([]any)
			nested += len(list)
		}
	}
	if nested != 3 {
		t.Fatalf("nested count: want 3, got %d", nested)
	}
}
