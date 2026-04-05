package storage

import (
	"context"
	"testing"
)

func TestMarkScanJobQueued(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, t.TempDir()+"/a.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	st := New(db)

	if err := st.CreateScanJob(ctx, "job1", "pending", `{}`); err != nil {
		t.Fatal(err)
	}
	ok, err := st.MarkScanJobQueued(ctx, "job1")
	if err != nil || !ok {
		t.Fatalf("mark queued ok=%v err=%v", ok, err)
	}
	ok2, err := st.MarkScanJobQueued(ctx, "job1")
	if err != nil {
		t.Fatal(err)
	}
	if ok2 {
		t.Fatal("expected second mark queued to be false")
	}
}

