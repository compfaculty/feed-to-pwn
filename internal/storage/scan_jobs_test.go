package storage

import (
	"context"
	"testing"
	"time"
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

func TestMarkScanJobRunningAndRetryable(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, t.TempDir()+"/b.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	st := New(db)
	if err := st.CreateScanJob(ctx, "job2", "pending", `{}`); err != nil {
		t.Fatal(err)
	}
	ok, err := st.MarkScanJobQueued(ctx, "job2")
	if err != nil || !ok {
		t.Fatalf("queue job2 ok=%v err=%v", ok, err)
	}
	started := time.Now().UTC()
	ok, attempts, err := st.MarkScanJobRunning(ctx, "job2", started)
	if err != nil || !ok {
		t.Fatalf("running job2 ok=%v attempts=%d err=%v", ok, attempts, err)
	}
	if attempts != 1 {
		t.Fatalf("attempts=%d want 1", attempts)
	}
	ok, err = st.MarkScanJobRetryable(ctx, "job2", "transient error")
	if err != nil || !ok {
		t.Fatalf("retryable job2 ok=%v err=%v", ok, err)
	}
	j, err := st.GetScanJob(ctx, "job2")
	if err != nil {
		t.Fatal(err)
	}
	if j.Status != "pending" {
		t.Fatalf("status=%q want pending", j.Status)
	}
	if j.AttemptCount != 1 {
		t.Fatalf("attempt_count=%d want 1", j.AttemptCount)
	}
}

func TestRequeueRunningScanJobs(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, t.TempDir()+"/c.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	st := New(db)
	if err := st.CreateScanJob(ctx, "job3", "running", `{}`); err != nil {
		t.Fatal(err)
	}
	n, err := st.RequeueRunningScanJobs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("requeued=%d want 1", n)
	}
	j, err := st.GetScanJob(ctx, "job3")
	if err != nil {
		t.Fatal(err)
	}
	if j.Status != "pending" {
		t.Fatalf("status=%q want pending", j.Status)
	}
}
