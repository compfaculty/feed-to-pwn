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
		JobID: "j", CVEID: "CVE-1", IP: "10.1.1.1", Tool: "n",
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
}
