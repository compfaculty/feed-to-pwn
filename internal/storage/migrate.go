package storage

import (
	"context"
	"database/sql"
	"fmt"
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
		config_json TEXT,
		error TEXT,
		created_at TEXT NOT NULL,
		started_at TEXT,
		finished_at TEXT
	);`,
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
	return nil
}
