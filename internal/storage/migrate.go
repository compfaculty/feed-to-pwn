package storage

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
)

var ddlStatements = []string{
	`CREATE TABLE IF NOT EXISTS cves (
		cve_id TEXT PRIMARY KEY,
		intel_json TEXT NOT NULL,
		updated_at TEXT NOT NULL
	);`,
	`CREATE INDEX IF NOT EXISTS idx_cves_updated ON cves(updated_at);`,
	`CREATE TABLE IF NOT EXISTS plans (
		cve_id TEXT PRIMARY KEY,
		plan_json TEXT NOT NULL,
		strategy TEXT NOT NULL DEFAULT '',
		updated_at TEXT NOT NULL
	);`,
	`CREATE INDEX IF NOT EXISTS idx_plans_strategy ON plans(strategy);`,
	`CREATE TABLE IF NOT EXISTS meta (
		k TEXT PRIMARY KEY,
		v TEXT NOT NULL
	);`,
	`CREATE TABLE IF NOT EXISTS host_services (
		ip TEXT NOT NULL,
		port INTEGER NOT NULL,
		proto TEXT,
		last_scan_at TEXT NOT NULL,
		title TEXT,
		server TEXT,
		url TEXT,
		metadata_json TEXT,
		PRIMARY KEY (ip, port)
	);`,
	`CREATE INDEX IF NOT EXISTS idx_host_services_ip ON host_services(ip);`,
	`CREATE INDEX IF NOT EXISTS idx_host_services_last ON host_services(last_scan_at);`,
	`CREATE TABLE IF NOT EXISTS scan_jobs (
		id TEXT PRIMARY KEY,
		status TEXT NOT NULL,
		attempt_count INTEGER NOT NULL DEFAULT 0,
		config_json TEXT,
		error TEXT,
		created_at TEXT NOT NULL,
		started_at TEXT,
		finished_at TEXT
	);`,
	`CREATE INDEX IF NOT EXISTS idx_scan_jobs_status_created ON scan_jobs(status, created_at);`,
	`CREATE TABLE IF NOT EXISTS scan_events (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		job_id TEXT NOT NULL,
		event_json TEXT NOT NULL,
		created_at TEXT NOT NULL
	);`,
	`CREATE INDEX IF NOT EXISTS idx_scan_events_job ON scan_events(job_id);`,
	`CREATE TABLE IF NOT EXISTS findings (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		job_id TEXT NOT NULL,
		cve_id TEXT NOT NULL,
		kind TEXT NOT NULL DEFAULT 'context',
		ip TEXT,
		port INTEGER,
		target TEXT,
		tool TEXT NOT NULL DEFAULT 'nuclei',
		template_id TEXT,
		matcher_name TEXT,
		severity TEXT,
		evidence_json TEXT NOT NULL,
		created_at TEXT NOT NULL,
		UNIQUE(job_id, tool, template_id, target, matcher_name)
	);`,
	`CREATE INDEX IF NOT EXISTS idx_findings_job ON findings(job_id);`,
	`CREATE INDEX IF NOT EXISTS idx_findings_cve ON findings(cve_id);`,
	`CREATE INDEX IF NOT EXISTS idx_findings_ip ON findings(ip);`,
}

func applyDDL(ctx context.Context, db *sql.DB) error {
	for _, stmt := range ddlStatements {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("ddl: %w", err)
		}
	}
	// Lightweight schema migration for older DB files.
	_, err := db.ExecContext(ctx, `ALTER TABLE findings ADD COLUMN kind TEXT NOT NULL DEFAULT 'context'`)
	if err != nil && !strings.Contains(strings.ToLower(err.Error()), "duplicate column name") {
		return fmt.Errorf("ddl alter findings.kind: %w", err)
	}
	if _, err := db.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS idx_findings_kind ON findings(kind)`); err != nil {
		return fmt.Errorf("ddl idx findings.kind: %w", err)
	}
	_, err = db.ExecContext(ctx, `ALTER TABLE scan_jobs ADD COLUMN attempt_count INTEGER NOT NULL DEFAULT 0`)
	if err != nil && !strings.Contains(strings.ToLower(err.Error()), "duplicate column name") {
		return fmt.Errorf("ddl alter scan_jobs.attempt_count: %w", err)
	}
	if _, err := db.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS idx_scan_jobs_status_created ON scan_jobs(status, created_at)`); err != nil {
		return fmt.Errorf("ddl idx scan_jobs status/created: %w", err)
	}
	return nil
}
