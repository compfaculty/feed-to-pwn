package parser

import (
	"context"
	"encoding/json"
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
		"event":  "masscan_open",
		"cve_id": "CVE-2099-0001",
		"record": map[string]any{
			"ip":    "192.0.2.10",
			"ports": []map[string]int{{"port": 443}},
		},
	}))
	must(st.AppendScanEvent(ctx, jobID, map[string]any{
		"event":  "rustscan_open",
		"cve_id": "CVE-2099-0001",
		"record": map[string]any{
			"ip":    "192.0.2.11",
			"ports": []int{22},
		},
	}))
	must(st.AppendScanEvent(ctx, jobID, map[string]any{
		"event":  "httpx_probe",
		"cve_id": "CVE-2099-0001",
		"record": map[string]any{
			"url":         "https://192.0.2.10/",
			"status-code": 200,
			"title":       "ok",
		},
	}))
	must(st.AppendScanEvent(ctx, jobID, map[string]any{
		"event":  "nmap_scan",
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
		if r.Tool == "nuclei" && r.Kind != "confirmed" {
			t.Fatalf("nuclei finding kind=%q want confirmed", r.Kind)
		}
		if r.Tool != "nuclei" && r.Kind != "context" {
			t.Fatalf("%s finding kind=%q want context", r.Tool, r.Kind)
		}
	}
	if tools["masscan"] != 1 || tools["rustscan"] != 1 || tools["httpx"] != 1 || tools["nmap"] != 1 {
		t.Fatalf("tool counts: %v", tools)
	}
}

func TestCorrelateNmapScan_VulscanCandidatesAsContext(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "v.db")
	db, err := storage.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	st := storage.New(db)
	jobID := "job-vulscan-1"
	if err := st.AppendScanEvent(ctx, jobID, map[string]any{
		"event":  "nmap_scan",
		"cve_id": "CVE-2099-9999",
		"xml": `<?xml version="1.0"?>
<nmaprun>
<host>
<address addr="192.0.2.33" addrtype="ipv4"/>
<ports>
<port protocol="tcp" portid="443">
<state state="open"/>
<service name="https" product="nginx" version="1.18"/>
<script id="vulscan/vulscan.nse" output="[CVE-2026-4326] Sample finding title"/>
</port>
</ports>
</host>
</nmaprun>`,
	}); err != nil {
		t.Fatal(err)
	}
	n, err := CorrelateJobFindings(ctx, st, jobID)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("inserted=%d want 2 (nmap context + vulscan context)", n)
	}
	rows, err := st.ListFindingsByCVEKind(ctx, "CVE-2026-4326", "context", 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) == 0 {
		t.Fatal("expected vulscan context finding")
	}
	found := false
	for _, r := range rows {
		if r.Tool == "vulscan" {
			found = true
			if r.Kind != "context" {
				t.Fatalf("vulscan kind=%q want context", r.Kind)
			}
		}
	}
	if !found {
		t.Fatalf("missing vulscan tool row: %#v", rows)
	}
}

func intelJSONSnews(t *testing.T) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"cve_id":  "CVE-2099-0990",
		"product": "Snews CMS",
		"vendor":  "",
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func nucleiEvent(t *testing.T, cveID string, match map[string]any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"event":  "nuclei_match",
		"cve_id": cveID,
		"match":  match,
	})
	if err != nil {
		t.Fatal(err)
	}
	return json.RawMessage(b)
}

func TestNucleiGating_RejectWithoutProductFingerprint(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	db, err := storage.Open(ctx, filepath.Join(dir, "g.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	st := storage.New(db)
	jobID := "job-gate-1"
	if err := st.UpsertCVE(ctx, "CVE-2099-0990", intelJSONSnews(t)); err != nil {
		t.Fatal(err)
	}
	match := map[string]any{
		"template-id": "CVE-2099-0990",
		"ip":          "192.0.2.50",
		"port":        80,
		"host":        "http://192.0.2.50:80",
		"info":        map[string]any{"severity": "high"},
	}
	if err := st.AppendScanEvent(ctx, jobID, map[string]any{
		"event":  "httpx_probe",
		"cve_id": "CVE-2099-0990",
		"record": map[string]any{
			"url":         "http://192.0.2.50/",
			"status-code": 200,
			"title":       "Welcome",
			"server":      "nginx",
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.AppendScanEvent(ctx, jobID, nucleiEvent(t, "CVE-2099-0990", match)); err != nil {
		t.Fatal(err)
	}
	n, err := CorrelateJobFindings(ctx, st, jobID)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("inserted=%d want 1 (httpx only)", n)
	}
	rows, err := st.ListFindingsByCVE(ctx, "CVE-2099-0990", 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.Tool == "nuclei" {
			t.Fatalf("unexpected nuclei finding: %+v", r)
		}
	}
}

func TestNucleiGating_AcceptWhenTechMatchesIntel(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	db, err := storage.Open(ctx, filepath.Join(dir, "g2.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	st := storage.New(db)
	jobID := "job-gate-2"
	if err := st.UpsertCVE(ctx, "CVE-2099-0990", intelJSONSnews(t)); err != nil {
		t.Fatal(err)
	}
	match := map[string]any{
		"template-id": "CVE-2099-0990",
		"ip":          "192.0.2.51",
		"port":        80,
		"host":        "http://192.0.2.51:80",
		"info":        map[string]any{"severity": "high"},
	}
	if err := st.AppendScanEvent(ctx, jobID, map[string]any{
		"event":  "httpx_probe",
		"cve_id": "CVE-2099-0990",
		"record": map[string]any{
			"url":         "http://192.0.2.51/",
			"status-code": 200,
			"server":      "nginx",
			"tech":        []string{"snews", "nginx"},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.AppendScanEvent(ctx, jobID, nucleiEvent(t, "CVE-2099-0990", match)); err != nil {
		t.Fatal(err)
	}
	n, err := CorrelateJobFindings(ctx, st, jobID)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("inserted=%d want 2", n)
	}
	rows, err := st.ListFindingsByCVE(ctx, "CVE-2099-0990", 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	var nuc int
	for _, r := range rows {
		if r.Tool == "nuclei" {
			nuc++
		}
	}
	if nuc != 1 {
		t.Fatalf("nuclei findings=%d want 1", nuc)
	}
}

func TestNucleiGating_SkipTemplateIDMismatch(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	db, err := storage.Open(ctx, filepath.Join(dir, "g3.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	st := storage.New(db)
	jobID := "job-gate-3"
	if err := st.UpsertCVE(ctx, "CVE-2099-0990", intelJSONSnews(t)); err != nil {
		t.Fatal(err)
	}
	match := map[string]any{
		"template-id": "CVE-2099-0001",
		"ip":          "192.0.2.52",
		"port":        80,
		"host":        "http://192.0.2.52:80",
	}
	if err := st.AppendScanEvent(ctx, jobID, map[string]any{
		"event":  "httpx_probe",
		"cve_id": "CVE-2099-0990",
		"record": map[string]any{
			"url":    "http://192.0.2.52/",
			"title":  "snews admin",
			"server": "nginx",
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.AppendScanEvent(ctx, jobID, nucleiEvent(t, "CVE-2099-0990", match)); err != nil {
		t.Fatal(err)
	}
	n, err := CorrelateJobFindings(ctx, st, jobID)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("inserted=%d want 1 (httpx only)", n)
	}
}

func TestNucleiGating_NonStrictAllowsEmptyIntel(t *testing.T) {
	t.Setenv("NUCLEI_STRICT_FINGERPRINT", "0")
	ctx := context.Background()
	dir := t.TempDir()
	db, err := storage.Open(ctx, filepath.Join(dir, "g4.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	st := storage.New(db)
	jobID := "job-gate-4"
	match := map[string]any{
		"template-id": "CVE-2099-0991",
		"ip":          "192.0.2.53",
		"port":        443,
		"host":        "https://192.0.2.53/",
	}
	if err := st.AppendScanEvent(ctx, jobID, nucleiEvent(t, "CVE-2099-0991", match)); err != nil {
		t.Fatal(err)
	}
	n, err := CorrelateJobFindings(ctx, st, jobID)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("inserted=%d want 1 nuclei", n)
	}
}

func TestNucleiGating_StrictRejectsEmptyIntel(t *testing.T) {
	t.Setenv("NUCLEI_STRICT_FINGERPRINT", "1")
	ctx := context.Background()
	dir := t.TempDir()
	db, err := storage.Open(ctx, filepath.Join(dir, "g5.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	st := storage.New(db)
	jobID := "job-gate-5"
	match := map[string]any{
		"template-id": "CVE-2099-0992",
		"ip":          "192.0.2.54",
		"port":        80,
		"host":        "http://192.0.2.54/",
	}
	if err := st.AppendScanEvent(ctx, jobID, nucleiEvent(t, "CVE-2099-0992", match)); err != nil {
		t.Fatal(err)
	}
	n, err := CorrelateJobFindings(ctx, st, jobID)
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("inserted=%d want 0", n)
	}
}

func TestConfidencePromoter_ConfirmsWithVulscanNmapHttpx(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	db, err := storage.Open(ctx, filepath.Join(dir, "cp.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	st := storage.New(db)
	jobID := "job-promote-1"
	if err := st.UpsertCVE(ctx, "CVE-2099-7777", intelJSONSnews(t)); err != nil {
		t.Fatal(err)
	}
	if err := st.AppendScanEvent(ctx, jobID, map[string]any{
		"event":  "httpx_probe",
		"cve_id": "CVE-2099-7777",
		"record": map[string]any{
			"url":    "https://192.0.2.88/",
			"ip":     "192.0.2.88",
			"port":   "443",
			"title":  "snews admin",
			"server": "nginx",
			"tech":   []string{"snews"},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.AppendScanEvent(ctx, jobID, map[string]any{
		"event":  "nmap_scan",
		"cve_id": "CVE-2099-7777",
		"xml": `<?xml version="1.0"?>
<nmaprun>
<host>
<address addr="192.0.2.88" addrtype="ipv4"/>
<ports>
<port protocol="tcp" portid="443">
<state state="open"/>
<service name="https" product="Snews CMS" version="1.0"/>
<script id="vulscan/vulscan.nse" output="[CVE-2099-7777] Sample title"/>
</port>
</ports>
</host>
</nmaprun>`,
	}); err != nil {
		t.Fatal(err)
	}
	n, err := CorrelateJobFindings(ctx, st, jobID)
	if err != nil {
		t.Fatal(err)
	}
	if n < 4 {
		t.Fatalf("inserted=%d want >=4", n)
	}
	rows, err := st.ListFindingsByCVEKind(ctx, "CVE-2099-7777", "confirmed", 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	var hasCorrelator bool
	for _, r := range rows {
		if r.Tool == "correlator" {
			hasCorrelator = true
			break
		}
	}
	if !hasCorrelator {
		t.Fatalf("expected correlator confirmed row, got %#v", rows)
	}
}

func TestConfidencePromoter_DoesNotConfirmWithoutHttpxIntelMatch(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	db, err := storage.Open(ctx, filepath.Join(dir, "cp2.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	st := storage.New(db)
	jobID := "job-promote-2"
	if err := st.UpsertCVE(ctx, "CVE-2099-7778", intelJSONSnews(t)); err != nil {
		t.Fatal(err)
	}
	if err := st.AppendScanEvent(ctx, jobID, map[string]any{
		"event":  "httpx_probe",
		"cve_id": "CVE-2099-7778",
		"record": map[string]any{
			"url":    "https://192.0.2.89/",
			"ip":     "192.0.2.89",
			"port":   "443",
			"title":  "welcome",
			"server": "nginx",
			"tech":   []string{"nginx"},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.AppendScanEvent(ctx, jobID, map[string]any{
		"event":  "nmap_scan",
		"cve_id": "CVE-2099-7778",
		"xml": `<?xml version="1.0"?>
<nmaprun><host><address addr="192.0.2.89" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="443"><state state="open"/><service name="https" product="Snews CMS" version="1.0"/>
<script id="vulscan/vulscan.nse" output="[CVE-2099-7778] Sample title"/></port>
</ports></host></nmaprun>`,
	}); err != nil {
		t.Fatal(err)
	}
	_, err = CorrelateJobFindings(ctx, st, jobID)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := st.ListFindingsByCVEKind(ctx, "CVE-2099-7778", "confirmed", 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.Tool == "correlator" {
			t.Fatalf("unexpected correlator confirmation: %+v", r)
		}
	}
}
