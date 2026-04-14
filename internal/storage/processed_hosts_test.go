package storage

import (
	"context"
	"encoding/json"
	"testing"
)

func TestListProcessedHostSummaries(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, t.TempDir()+"/t.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	st := New(db)
	if err := st.UpsertHostService(ctx, "10.1.1.1", 80, "tcp", "t", "srv", "http://10.1.1.1", "{}"); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertFinding(ctx, Finding{
		JobID: "j", CVEID: "CVE-1", Kind: "confirmed", IP: "10.1.1.1", Tool: "nuclei",
		Evidence: json.RawMessage(`{}`),
	}); err != nil {
		t.Fatal(err)
	}
	// Recon rows must not appear in host directory CVE column.
	if err := st.UpsertFinding(ctx, Finding{
		JobID: "j2", CVEID: "CVE-9999", Kind: "context", IP: "10.1.1.1", Tool: "httpx",
		Evidence: json.RawMessage(`{}`),
	}); err != nil {
		t.Fatal(err)
	}
	out, total, err := st.ListProcessedHostSummaries(ctx, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(out) != 1 {
		t.Fatalf("total=%d len=%d", total, len(out))
	}
	if out[0].CVEIDs != "CVE-1" {
		t.Fatalf("cve_ids: want confirmed-only CVE-1, got %q", out[0].CVEIDs)
	}
}
