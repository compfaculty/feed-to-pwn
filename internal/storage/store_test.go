package storage

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestOpenMigrateRoundTrip(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "t.db")
	db, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	s := New(db)

	if err := s.UpsertCVE(ctx, "CVE-2099-0001", `{"cve_id":"CVE-2099-0001"}`); err != nil {
		t.Fatal(err)
	}
	b, err := s.GetIntel(ctx, "CVE-2099-0001")
	if err != nil || string(b) == "" {
		t.Fatalf("intel %v %q", err, b)
	}

	if err := s.UpsertPlan(ctx, "CVE-2099-0001", `{"cve_id":"CVE-2099-0001","strategy":"staged"}`, "staged"); err != nil {
		t.Fatal(err)
	}
	pj, st, err := s.GetPlan(ctx, "CVE-2099-0001")
	if err != nil || st != "staged" {
		t.Fatalf("plan %v %s", err, st)
	}
	if string(pj) == "" {
		t.Fatal("empty plan json")
	}

	if err := s.UpsertHostService(ctx, "10.0.0.1", 443, "tcp", "t", "srv", "https://10.0.0.1", `{}`); err != nil {
		t.Fatal(err)
	}
	rows, err := s.ListHostServicesByIP(ctx, "10.0.0.1", time.Hour)
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows %v %d", err, len(rows))
	}
	if !rows[0].Fresh {
		t.Fatal("expected fresh")
	}

	fresh, missing, err := s.GetFreshPorts(ctx, "10.0.0.1", []int{443, 80}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if len(missing) != 1 || missing[0] != 80 {
		t.Fatalf("missing: %v", missing)
	}
	if len(fresh) != 1 || !fresh[443].Fresh {
		t.Fatalf("fresh: %v", fresh)
	}
}
