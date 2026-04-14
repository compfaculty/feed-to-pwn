package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"time"
)

// Store is the application persistence layer.
type Store struct {
	db      *sql.DB
	dbLog   *log.Logger
	dbTrace bool
}

func New(db *sql.DB) *Store {
	return &Store{db: db}
}

func (s *Store) DB() *sql.DB {
	return s.db
}

func (s *Store) Ping(ctx context.Context) (err error) {
	defer func() { s.trace("Ping", err) }()
	return s.db.PingContext(ctx)
}

// --- CVEs ---

func (s *Store) UpsertCVE(ctx context.Context, cveID, intelJSON string) (err error) {
	defer func() { s.trace("UpsertCVE", err, "cve_id", cveID, "intel_bytes", len(intelJSON)) }()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO cves(cve_id, intel_json, updated_at) VALUES(?,?,?)
		ON CONFLICT(cve_id) DO UPDATE SET intel_json=excluded.intel_json, updated_at=excluded.updated_at
	`, cveID, intelJSON, now)
	return err
}

func (s *Store) GetIntel(ctx context.Context, cveID string) (data []byte, err error) {
	defer func() {
		n := 0
		if data != nil {
			n = len(data)
		}
		s.trace("GetIntel", err, "cve_id", cveID, "bytes", n)
	}()
	var j string
	err = s.db.QueryRowContext(ctx, `SELECT intel_json FROM cves WHERE cve_id=?`, cveID).Scan(&j)
	if err == sql.ErrNoRows {
		return nil, err
	}
	if err != nil {
		return nil, err
	}
	return []byte(j), nil
}

type CVEListItem struct {
	CVEID     string `json:"cve_id"`
	UpdatedAt string `json:"updated_at"`
}

func (s *Store) ListCVEs(ctx context.Context, limit, offset int, q string) (out []CVEListItem, total int, err error) {
	defer func() {
		n := 0
		if out != nil {
			n = len(out)
		}
		s.trace("ListCVEs", err, "limit", limit, "offset", offset, "q_len", len(strings.TrimSpace(q)), "returned", n, "total", total)
	}()
	if limit <= 0 {
		limit = 50
	}
	q = strings.TrimSpace(q)
	var args []any
	where := "1=1"
	if q != "" {
		where = "(cve_id LIKE ? OR intel_json LIKE ?)"
		pat := "%" + q + "%"
		args = append(args, pat, pat)
	}

	countQ := "SELECT COUNT(*) FROM cves WHERE " + where
	if err = s.db.QueryRowContext(ctx, countQ, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	args = append(args, limit, offset)
	rows, err2 := s.db.QueryContext(ctx,
		`SELECT cve_id, updated_at FROM cves WHERE `+where+` ORDER BY updated_at DESC LIMIT ? OFFSET ?`,
		args...)
	if err2 != nil {
		return nil, 0, err2
	}
	defer rows.Close()
	for rows.Next() {
		var it CVEListItem
		if err = rows.Scan(&it.CVEID, &it.UpdatedAt); err != nil {
			return nil, 0, err
		}
		out = append(out, it)
	}
	err = rows.Err()
	return out, total, err
}

// --- Plans ---

func (s *Store) UpsertPlan(ctx context.Context, cveID, planJSON, strategy string) (err error) {
	defer func() { s.trace("UpsertPlan", err, "cve_id", cveID, "plan_bytes", len(planJSON), "strategy", strategy) }()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO plans(cve_id, plan_json, strategy, updated_at) VALUES(?,?,?,?)
		ON CONFLICT(cve_id) DO UPDATE SET plan_json=excluded.plan_json, strategy=excluded.strategy, updated_at=excluded.updated_at
	`, cveID, planJSON, strategy, now)
	return err
}

// UpsertPlanIfChanged upserts only when plan_json or strategy differs.
// Returns changed=true when an INSERT/UPDATE occurred (and updated_at advanced).
func (s *Store) UpsertPlanIfChanged(ctx context.Context, cveID, planJSON, strategy string) (changed bool, err error) {
	defer func() {
		s.trace("UpsertPlanIfChanged", err, "cve_id", cveID, "changed", changed, "plan_bytes", len(planJSON))
	}()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO plans(cve_id, plan_json, strategy, updated_at) VALUES(?,?,?,?)
		ON CONFLICT(cve_id) DO UPDATE SET
			plan_json=excluded.plan_json,
			strategy=excluded.strategy,
			updated_at=excluded.updated_at
		WHERE plans.plan_json != excluded.plan_json OR plans.strategy != excluded.strategy
	`, cveID, planJSON, strategy, now)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	changed = n > 0
	return changed, nil
}

func (s *Store) GetPlan(ctx context.Context, cveID string) (planJSON []byte, strategy string, err error) {
	defer func() {
		nb := 0
		if planJSON != nil {
			nb = len(planJSON)
		}
		s.trace("GetPlan", err, "cve_id", cveID, "plan_bytes", nb, "strategy", strategy)
	}()
	var pj, st string
	err = s.db.QueryRowContext(ctx, `SELECT plan_json, strategy FROM plans WHERE cve_id=?`, cveID).Scan(&pj, &st)
	if err != nil {
		return nil, "", err
	}
	strategy = st
	return []byte(pj), strategy, nil
}

// --- Meta ---

func (s *Store) MetaGet(ctx context.Context, k string) (v string, err error) {
	defer func() { s.trace("MetaGet", err, "k", k, "v_len", len(v)) }()
	err = s.db.QueryRowContext(ctx, `SELECT v FROM meta WHERE k=?`, k).Scan(&v)
	if err == sql.ErrNoRows {
		err = nil
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return v, nil
}

func (s *Store) MetaSet(ctx context.Context, k, v string) (err error) {
	defer func() { s.trace("MetaSet", err, "k", k, "v_len", len(v)) }()
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO meta(k, v) VALUES(?,?)
		ON CONFLICT(k) DO UPDATE SET v=excluded.v
	`, k, v)
	return err
}

// --- host_services ---

type HostServiceRow struct {
	IP           string    `json:"ip"`
	Port         int       `json:"port"`
	Proto        string    `json:"proto,omitempty"`
	LastScanAt   time.Time `json:"last_scan_at"`
	Title        string    `json:"title,omitempty"`
	Server       string    `json:"server,omitempty"`
	URL          string    `json:"url,omitempty"`
	MetadataJSON string    `json:"metadata_json,omitempty"`
	Fresh        bool      `json:"fresh"`
}

func (s *Store) UpsertHostService(ctx context.Context, ip string, port int, proto string, title, server, url, metadataJSON string) (err error) {
	defer func() {
		s.trace("UpsertHostService", err, "ip", ip, "port", port, "meta_bytes", len(metadataJSON))
	}()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO host_services(ip, port, proto, last_scan_at, title, server, url, metadata_json)
		VALUES(?,?,?,?,?,?,?,?)
		ON CONFLICT(ip, port) DO UPDATE SET
			proto=excluded.proto,
			last_scan_at=excluded.last_scan_at,
			title=excluded.title,
			server=excluded.server,
			url=excluded.url,
			metadata_json=excluded.metadata_json
	`, ip, port, nullStr(proto), now, nullStr(title), nullStr(server), nullStr(url), nullStr(metadataJSON))
	return err
}

func nullStr(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// ProcessedHostSummary aggregates host_services (and confirmed CVE IDs) per IP for directory UIs.
type ProcessedHostSummary struct {
	IP           string `json:"ip"`
	ServiceCount int    `json:"service_count"`
	Ports        string `json:"ports"`    // comma-separated numeric ports
	Services     string `json:"services"` // port/proto pairs, e.g. "80/tcp, 443/tcp"
	Title        string `json:"title,omitempty"`
	Banner       string `json:"banner,omitempty"` // http "Server" / fingerprint-style field
	// CVEIDs lists distinct CVEs from confirmed findings only.
	// Context-only recon signals must not inflate confirmed vulnerability identity.
	CVEIDs     string `json:"cve_ids,omitempty"`
	LastScanAt string `json:"last_scan_at"`
}

// ListProcessedHostSummaries returns one row per distinct IP in host_services, newest activity first.
func (s *Store) ListProcessedHostSummaries(ctx context.Context, limit, offset int) (out []ProcessedHostSummary, total int, err error) {
	defer func() {
		n := 0
		if out != nil {
			n = len(out)
		}
		s.trace("ListProcessedHostSummaries", err, "limit", limit, "offset", offset, "returned", n, "total", total)
	}()
	if limit <= 0 {
		limit = 50
	}
	if err = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM (SELECT 1 FROM host_services GROUP BY ip)`).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err2 := s.db.QueryContext(ctx, `
		SELECT
			h.ip,
			COUNT(*) AS service_count,
			MAX(h.last_scan_at) AS last_scan_at,
			group_concat(CAST(h.port AS TEXT), ',') AS ports,
			group_concat(CAST(h.port AS TEXT) || '/' || COALESCE(NULLIF(TRIM(h.proto),''), 'tcp'), ', ') AS services,
			MAX(NULLIF(TRIM(h.title), '')) AS title,
			MAX(NULLIF(TRIM(h.server), '')) AS banner,
			(SELECT group_concat(c, ', ') FROM (SELECT DISTINCT cve_id AS c FROM findings f WHERE f.ip = h.ip AND lower(trim(COALESCE(f.kind,''))) = 'confirmed')) AS cve_ids
		FROM host_services h
		GROUP BY h.ip
		ORDER BY MAX(h.last_scan_at) DESC
		LIMIT ? OFFSET ?
	`, limit, offset)
	if err2 != nil {
		return nil, 0, err2
	}
	defer rows.Close()
	for rows.Next() {
		var r ProcessedHostSummary
		var title, banner, cve sql.NullString
		if err = rows.Scan(&r.IP, &r.ServiceCount, &r.LastScanAt, &r.Ports, &r.Services, &title, &banner, &cve); err != nil {
			return nil, 0, err
		}
		r.Title = title.String
		r.Banner = banner.String
		r.CVEIDs = cve.String
		out = append(out, r)
	}
	err = rows.Err()
	return out, total, err
}

func (s *Store) ListHostServicesByIP(ctx context.Context, ip string, cacheTTL time.Duration) (out []HostServiceRow, err error) {
	defer func() {
		n := 0
		if out != nil {
			n = len(out)
		}
		s.trace("ListHostServicesByIP", err, "ip", ip, "returned", n)
	}()
	rows, err := s.db.QueryContext(ctx, `
		SELECT ip, port, COALESCE(proto,''), last_scan_at, COALESCE(title,''), COALESCE(server,''), COALESCE(url,''), COALESCE(metadata_json,'')
		FROM host_services WHERE ip=? ORDER BY port
	`, ip)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cutoff := time.Now().UTC().Add(-cacheTTL)
	for rows.Next() {
		var r HostServiceRow
		var last string
		if err = rows.Scan(&r.IP, &r.Port, &r.Proto, &last, &r.Title, &r.Server, &r.URL, &r.MetadataJSON); err != nil {
			return nil, err
		}
		r.LastScanAt, _ = time.Parse(time.RFC3339Nano, last)
		if r.LastScanAt.IsZero() {
			r.LastScanAt, _ = time.Parse(time.RFC3339, last)
		}
		if cacheTTL > 0 && !r.LastScanAt.Before(cutoff) {
			r.Fresh = true
		}
		out = append(out, r)
	}
	err = rows.Err()
	return out, err
}

// GetFreshPorts returns snapshots for ports that are still within TTL; missing lists ports without fresh rows.
func (s *Store) GetFreshPorts(ctx context.Context, ip string, ports []int, ttl time.Duration) (fresh map[int]HostServiceRow, missing []int, err error) {
	defer func() {
		nf := 0
		if fresh != nil {
			nf = len(fresh)
		}
		s.trace("GetFreshPorts", err, "ip", ip, "ports_requested", len(ports), "fresh", nf, "missing", len(missing))
	}()
	fresh = make(map[int]HostServiceRow)
	cutoff := time.Now().UTC().Add(-ttl)

	for _, p := range ports {
		var r HostServiceRow
		var proto, title, server, url, meta sql.NullString
		var last string
		err = s.db.QueryRowContext(ctx, `
			SELECT ip, port, proto, last_scan_at, title, server, url, metadata_json
			FROM host_services WHERE ip=? AND port=?
		`, ip, p).Scan(&r.IP, &r.Port, &proto, &last, &title, &server, &url, &meta)
		if err == sql.ErrNoRows {
			missing = append(missing, p)
			err = nil
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		r.Proto = proto.String
		r.Title = title.String
		r.Server = server.String
		r.URL = url.String
		r.MetadataJSON = meta.String
		r.LastScanAt, _ = time.Parse(time.RFC3339Nano, last)
		if r.LastScanAt.IsZero() {
			r.LastScanAt, _ = time.Parse(time.RFC3339, last)
		}
		if r.LastScanAt.Before(cutoff) {
			missing = append(missing, p)
			continue
		}
		r.Fresh = true
		fresh[p] = r
	}
	return fresh, missing, nil
}

// --- scan_jobs ---

type ScanJob struct {
	ID           string     `json:"id"`
	Status       string     `json:"status"`
	AttemptCount int        `json:"attempt_count"`
	ConfigJSON   string     `json:"config_json,omitempty"`
	Error        string     `json:"error,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	StartedAt    *time.Time `json:"started_at,omitempty"`
	FinishedAt   *time.Time `json:"finished_at,omitempty"`
}

func (s *Store) CreateScanJob(ctx context.Context, id, status, configJSON string) (err error) {
	defer func() {
		s.trace("CreateScanJob", err, "job_id", id, "status", status, "config_bytes", len(configJSON))
	}()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err = s.db.ExecContext(ctx, `INSERT INTO scan_jobs(id, status, config_json, created_at) VALUES(?,?,?,?)`, id, status, configJSON, now)
	return err
}

// MarkScanJobQueued atomically transitions a job from pending->queued.
// Returns true when the transition occurred.
func (s *Store) MarkScanJobQueued(ctx context.Context, id string) (ok bool, err error) {
	defer func() { s.trace("MarkScanJobQueued", err, "job_id", id, "transitioned", ok) }()
	res, err := s.db.ExecContext(ctx, `UPDATE scan_jobs SET status='queued' WHERE id=? AND status='pending'`, id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	ok = n > 0
	return ok, nil
}

// ListScanJobsByStatus returns most-recent jobs in a given status.
func (s *Store) ListScanJobsByStatus(ctx context.Context, status string, limit int) (out []ScanJob, err error) {
	defer func() {
		n := 0
		if out != nil {
			n = len(out)
		}
		s.trace("ListScanJobsByStatus", err, "status", status, "limit", limit, "returned", n)
	}()
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, status, COALESCE(attempt_count,0), COALESCE(config_json,''), COALESCE(error,''), created_at, COALESCE(started_at,''), COALESCE(finished_at,'')
		FROM scan_jobs
		WHERE status=?
		ORDER BY created_at ASC
		LIMIT ?
	`, status, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var j ScanJob
		var created, started, finished string
		if err = rows.Scan(&j.ID, &j.Status, &j.AttemptCount, &j.ConfigJSON, &j.Error, &created, &started, &finished); err != nil {
			return nil, err
		}
		j.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
		if j.CreatedAt.IsZero() {
			j.CreatedAt, _ = time.Parse(time.RFC3339, created)
		}
		if strings.TrimSpace(started) != "" {
			t, _ := time.Parse(time.RFC3339Nano, started)
			if t.IsZero() {
				t, _ = time.Parse(time.RFC3339, started)
			}
			j.StartedAt = &t
		}
		if strings.TrimSpace(finished) != "" {
			t, _ := time.Parse(time.RFC3339Nano, finished)
			if t.IsZero() {
				t, _ = time.Parse(time.RFC3339, finished)
			}
			j.FinishedAt = &t
		}
		out = append(out, j)
	}
	err = rows.Err()
	return out, err
}

// ListScanJobsRecent returns the newest jobs regardless of status (created_at DESC).
func (s *Store) ListScanJobsRecent(ctx context.Context, limit int) (out []ScanJob, err error) {
	defer func() {
		n := 0
		if out != nil {
			n = len(out)
		}
		s.trace("ListScanJobsRecent", err, "limit", limit, "returned", n)
	}()
	if limit <= 0 {
		limit = 50
	}
	rows, err2 := s.db.QueryContext(ctx, `
		SELECT id, status, COALESCE(attempt_count,0), COALESCE(config_json,''), COALESCE(error,''), created_at, COALESCE(started_at,''), COALESCE(finished_at,'')
		FROM scan_jobs
		ORDER BY created_at DESC
		LIMIT ?
	`, limit)
	if err2 != nil {
		return nil, err2
	}
	defer rows.Close()
	for rows.Next() {
		var j ScanJob
		var created, started, finished string
		if err = rows.Scan(&j.ID, &j.Status, &j.AttemptCount, &j.ConfigJSON, &j.Error, &created, &started, &finished); err != nil {
			return nil, err
		}
		j.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
		if j.CreatedAt.IsZero() {
			j.CreatedAt, _ = time.Parse(time.RFC3339, created)
		}
		if strings.TrimSpace(started) != "" {
			t, _ := time.Parse(time.RFC3339Nano, started)
			if t.IsZero() {
				t, _ = time.Parse(time.RFC3339, started)
			}
			j.StartedAt = &t
		}
		if strings.TrimSpace(finished) != "" {
			t, _ := time.Parse(time.RFC3339Nano, finished)
			if t.IsZero() {
				t, _ = time.Parse(time.RFC3339, finished)
			}
			j.FinishedAt = &t
		}
		out = append(out, j)
	}
	err = rows.Err()
	return out, err
}

func (s *Store) UpdateScanJob(ctx context.Context, id, status, errMsg string, started, finished *time.Time) (err error) {
	defer func() {
		s.trace("UpdateScanJob", err, "job_id", id, "status", status, "err_msg_len", len(errMsg))
	}()
	var sa, fa any
	if started != nil {
		sa = started.UTC().Format(time.RFC3339Nano)
	}
	if finished != nil {
		fa = finished.UTC().Format(time.RFC3339Nano)
	}
	_, err = s.db.ExecContext(ctx, `
		UPDATE scan_jobs SET status=?, error=?, started_at=COALESCE(?, started_at), finished_at=COALESCE(?, finished_at) WHERE id=?
	`, status, nullStr(errMsg), sa, fa, id)
	return err
}

func (s *Store) GetScanJob(ctx context.Context, id string) (job *ScanJob, err error) {
	defer func() {
		st := ""
		if job != nil {
			st = job.Status
		}
		s.trace("GetScanJob", err, "job_id", id, "status", st)
	}()
	var j ScanJob
	var cfg, errS sql.NullString
	var ca, stAt, finAt sql.NullString
	err = s.db.QueryRowContext(ctx, `
		SELECT id, status, COALESCE(attempt_count,0), config_json, error, created_at, started_at, finished_at FROM scan_jobs WHERE id=?`, id,
	).Scan(&j.ID, &j.Status, &j.AttemptCount, &cfg, &errS, &ca, &stAt, &finAt)
	if err != nil {
		return nil, err
	}
	j.ConfigJSON = cfg.String
	j.Error = errS.String
	j.CreatedAt, _ = time.Parse(time.RFC3339Nano, ca.String)
	if j.CreatedAt.IsZero() {
		j.CreatedAt, _ = time.Parse(time.RFC3339, ca.String)
	}
	if stAt.Valid {
		t, _ := time.Parse(time.RFC3339Nano, stAt.String)
		if t.IsZero() {
			t, _ = time.Parse(time.RFC3339, stAt.String)
		}
		j.StartedAt = &t
	}
	if finAt.Valid {
		t, _ := time.Parse(time.RFC3339Nano, finAt.String)
		if t.IsZero() {
			t, _ = time.Parse(time.RFC3339, finAt.String)
		}
		j.FinishedAt = &t
	}
	job = &j
	return job, nil
}

// MarkScanJobRunning atomically transitions a queued/pending job to running and increments attempt_count.
func (s *Store) MarkScanJobRunning(ctx context.Context, id string, started time.Time) (ok bool, attemptCount int, err error) {
	defer func() {
		s.trace("MarkScanJobRunning", err, "job_id", id, "transitioned", ok, "attempt_count", attemptCount)
	}()
	ts := started.UTC().Format(time.RFC3339Nano)
	res, err := s.db.ExecContext(ctx, `
		UPDATE scan_jobs
		SET status='running', started_at=?, finished_at=NULL, error=NULL, attempt_count=COALESCE(attempt_count,0)+1
		WHERE id=? AND status IN ('queued','pending')
	`, ts, id)
	if err != nil {
		return false, 0, err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return false, 0, nil
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(attempt_count,0) FROM scan_jobs WHERE id=?`, id).Scan(&attemptCount); err != nil {
		return false, 0, err
	}
	return true, attemptCount, nil
}

// MarkScanJobRetryable sets a running/failed job back to pending for dispatcher pickup.
func (s *Store) MarkScanJobRetryable(ctx context.Context, id, errMsg string) (ok bool, err error) {
	defer func() { s.trace("MarkScanJobRetryable", err, "job_id", id, "transitioned", ok) }()
	res, err := s.db.ExecContext(ctx, `
		UPDATE scan_jobs
		SET status='pending', error=?, finished_at=NULL
		WHERE id=? AND status IN ('running','failed')
	`, nullStr(strings.TrimSpace(errMsg)), id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// RequeueRunningScanJobs marks previously running jobs as pending so they can resume after restart.
func (s *Store) RequeueRunningScanJobs(ctx context.Context) (count int, err error) {
	defer func() { s.trace("RequeueRunningScanJobs", err, "count", count) }()
	res, err := s.db.ExecContext(ctx, `
		UPDATE scan_jobs
		SET status='pending', error=COALESCE(error,'') || CASE WHEN COALESCE(error,'')='' THEN '' ELSE ' | ' END || 'resumed_after_restart'
		WHERE status='running'
	`)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

func (s *Store) AppendScanEvent(ctx context.Context, jobID string, event any) (err error) {
	var nbytes int
	defer func() { s.trace("AppendScanEvent", err, "job_id", jobID, "event_bytes", nbytes) }()
	b, err := json.Marshal(event)
	if err != nil {
		return err
	}
	nbytes = len(b)
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err = s.db.ExecContext(ctx, `INSERT INTO scan_events(job_id, event_json, created_at) VALUES(?,?,?)`, jobID, string(b), now)
	return err
}

type ScanEventRow struct {
	ID        int64           `json:"id"`
	JobID     string          `json:"job_id"`
	Event     json.RawMessage `json:"event"`
	CreatedAt time.Time       `json:"created_at"`
}

func (s *Store) ListScanEvents(ctx context.Context, jobID string, limit, offset int) (out []ScanEventRow, err error) {
	defer func() {
		n := 0
		if out != nil {
			n = len(out)
		}
		s.trace("ListScanEvents", err, "job_id", jobID, "limit", limit, "offset", offset, "returned", n)
	}()
	if limit <= 0 {
		limit = 500
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, job_id, event_json, created_at
		FROM scan_events
		WHERE job_id=?
		ORDER BY id ASC
		LIMIT ? OFFSET ?
	`, jobID, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var r ScanEventRow
		var ev string
		var created string
		if err = rows.Scan(&r.ID, &r.JobID, &ev, &created); err != nil {
			return nil, err
		}
		r.Event = json.RawMessage(ev)
		r.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
		if r.CreatedAt.IsZero() {
			r.CreatedAt, _ = time.Parse(time.RFC3339, created)
		}
		out = append(out, r)
	}
	err = rows.Err()
	return out, err
}

// --- findings ---

type Finding struct {
	ID          int64           `json:"id"`
	JobID       string          `json:"job_id"`
	CVEID       string          `json:"cve_id"`
	Kind        string          `json:"kind"`
	IP          string          `json:"ip,omitempty"`
	Port        int             `json:"port,omitempty"`
	Target      string          `json:"target,omitempty"`
	Tool        string          `json:"tool"`
	TemplateID  string          `json:"template_id,omitempty"`
	MatcherName string          `json:"matcher_name,omitempty"`
	Severity    string          `json:"severity,omitempty"`
	Evidence    json.RawMessage `json:"evidence"`
	CreatedAt   time.Time       `json:"created_at"`
}

func (s *Store) UpsertFinding(ctx context.Context, f Finding) (err error) {
	defer func() {
		s.trace("UpsertFinding", err, "job_id", strings.TrimSpace(f.JobID), "cve_id", strings.TrimSpace(f.CVEID),
			"template_id", strings.TrimSpace(f.TemplateID), "evidence_bytes", len(f.Evidence))
	}()
	if strings.TrimSpace(f.JobID) == "" {
		return fmt.Errorf("missing job_id")
	}
	if strings.TrimSpace(f.CVEID) == "" {
		return fmt.Errorf("missing cve_id")
	}
	tool := strings.TrimSpace(f.Tool)
	if tool == "" {
		tool = "nuclei"
	}
	kind := normalizeFindingKind(f.Kind)
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err = s.db.ExecContext(ctx, `
		INSERT OR IGNORE INTO findings(job_id, cve_id, kind, ip, port, target, tool, template_id, matcher_name, severity, evidence_json, created_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
	`, f.JobID, f.CVEID, kind, nullStr(strings.TrimSpace(f.IP)), nullInt(f.Port), nullStr(strings.TrimSpace(f.Target)), tool,
		nullStr(strings.TrimSpace(f.TemplateID)), nullStr(strings.TrimSpace(f.MatcherName)), nullStr(strings.TrimSpace(f.Severity)), string(f.Evidence), now)
	if err == nil {
		return nil
	}
	// Backward-compat path for older DBs before "kind" migration.
	_, err = s.db.ExecContext(ctx, `
		INSERT OR IGNORE INTO findings(job_id, cve_id, ip, port, target, tool, template_id, matcher_name, severity, evidence_json, created_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?)
	`, f.JobID, f.CVEID, nullStr(strings.TrimSpace(f.IP)), nullInt(f.Port), nullStr(strings.TrimSpace(f.Target)), tool,
		nullStr(strings.TrimSpace(f.TemplateID)), nullStr(strings.TrimSpace(f.MatcherName)), nullStr(strings.TrimSpace(f.Severity)), string(f.Evidence), now)
	return err
}

func nullInt(n int) any {
	if n <= 0 {
		return nil
	}
	return n
}

func (s *Store) ListFindingsByIP(ctx context.Context, ip string, limit, offset int) (out []Finding, err error) {
	return s.ListFindingsByIPKind(ctx, ip, "", limit, offset)
}

func (s *Store) ListFindingsByIPKind(ctx context.Context, ip, kind string, limit, offset int) (out []Finding, err error) {
	defer func() {
		n := 0
		if out != nil {
			n = len(out)
		}
		s.trace("ListFindingsByIPKind", err, "ip", ip, "kind", normalizeFindingKindFilter(kind), "limit", limit, "returned", n)
	}()
	if limit <= 0 {
		limit = 200
	}
	k := normalizeFindingKindFilter(kind)
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, job_id, cve_id, COALESCE(kind,'context'), COALESCE(ip,''), COALESCE(port,0), COALESCE(target,''), COALESCE(tool,''), COALESCE(template_id,''), COALESCE(matcher_name,''), COALESCE(severity,''), evidence_json, created_at
		FROM findings
		WHERE ip=? AND (?='' OR kind=?)
		ORDER BY id DESC
		LIMIT ? OFFSET ?
	`, ip, k, k, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var f Finding
		var created string
		var evidence string
		if err = rows.Scan(&f.ID, &f.JobID, &f.CVEID, &f.Kind, &f.IP, &f.Port, &f.Target, &f.Tool, &f.TemplateID, &f.MatcherName, &f.Severity, &evidence, &created); err != nil {
			return nil, err
		}
		f.Kind = normalizeFindingKind(f.Kind)
		f.Evidence = json.RawMessage(evidence)
		f.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
		if f.CreatedAt.IsZero() {
			f.CreatedAt, _ = time.Parse(time.RFC3339, created)
		}
		out = append(out, f)
	}
	err = rows.Err()
	return out, err
}

func (s *Store) ListFindingsByCVE(ctx context.Context, cveID string, limit, offset int) (out []Finding, err error) {
	return s.ListFindingsByCVEKind(ctx, cveID, "", limit, offset)
}

func (s *Store) ListFindingsByCVEKind(ctx context.Context, cveID, kind string, limit, offset int) (out []Finding, err error) {
	defer func() {
		n := 0
		if out != nil {
			n = len(out)
		}
		s.trace("ListFindingsByCVEKind", err, "cve_id", cveID, "kind", normalizeFindingKindFilter(kind), "limit", limit, "returned", n)
	}()
	if limit <= 0 {
		limit = 200
	}
	k := normalizeFindingKindFilter(kind)
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, job_id, cve_id, COALESCE(kind,'context'), COALESCE(ip,''), COALESCE(port,0), COALESCE(target,''), COALESCE(tool,''), COALESCE(template_id,''), COALESCE(matcher_name,''), COALESCE(severity,''), evidence_json, created_at
		FROM findings
		WHERE cve_id=? AND (?='' OR kind=?)
		ORDER BY id DESC
		LIMIT ? OFFSET ?
	`, cveID, k, k, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var f Finding
		var created string
		var evidence string
		if err = rows.Scan(&f.ID, &f.JobID, &f.CVEID, &f.Kind, &f.IP, &f.Port, &f.Target, &f.Tool, &f.TemplateID, &f.MatcherName, &f.Severity, &evidence, &created); err != nil {
			return nil, err
		}
		f.Kind = normalizeFindingKind(f.Kind)
		f.Evidence = json.RawMessage(evidence)
		f.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
		if f.CreatedAt.IsZero() {
			f.CreatedAt, _ = time.Parse(time.RFC3339, created)
		}
		out = append(out, f)
	}
	err = rows.Err()
	return out, err
}

func normalizeFindingKind(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "confirmed":
		return "confirmed"
	default:
		return "context"
	}
}

func normalizeFindingKindFilter(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "all":
		return ""
	case "confirmed":
		return "confirmed"
	default:
		return "context"
	}
}

func (s *Store) ListScanEventsJSON(ctx context.Context, jobID string) (out []json.RawMessage, err error) {
	defer func() {
		n := 0
		if out != nil {
			n = len(out)
		}
		s.trace("ListScanEventsJSON", err, "job_id", jobID, "returned", n)
	}()
	rows, err := s.db.QueryContext(ctx, `SELECT event_json FROM scan_events WHERE job_id=? ORDER BY id`, jobID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var ev string
		if err = rows.Scan(&ev); err != nil {
			return nil, err
		}
		out = append(out, json.RawMessage(ev))
	}
	err = rows.Err()
	return out, err
}

// --- stats ---

type Stats struct {
	CVECount         int            `json:"cve_count"`
	PlanCount        int            `json:"plan_count"`
	StagedPlanCount  int            `json:"staged_plan_count"`
	HostServiceCount int            `json:"host_service_count"`
	ScanJobsByStatus map[string]int `json:"scan_jobs_by_status"`
}

func (s *Store) Stats(ctx context.Context) (st Stats, err error) {
	defer func() {
		s.trace("Stats", err, "cve_count", st.CVECount, "plan_count", st.PlanCount)
	}()
	st.ScanJobsByStatus = make(map[string]int)
	if err = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM cves`).Scan(&st.CVECount); err != nil {
		return st, err
	}
	if err = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM plans`).Scan(&st.PlanCount); err != nil {
		return st, err
	}
	if err = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM plans WHERE strategy='staged'`).Scan(&st.StagedPlanCount); err != nil {
		return st, err
	}
	if err = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM host_services`).Scan(&st.HostServiceCount); err != nil {
		return st, err
	}
	rows, err2 := s.db.QueryContext(ctx, `SELECT status, COUNT(*) FROM scan_jobs GROUP BY status`)
	if err2 != nil {
		return st, err2
	}
	defer rows.Close()
	for rows.Next() {
		var status string
		var n int
		if err = rows.Scan(&status, &n); err != nil {
			return st, err
		}
		st.ScanJobsByStatus[status] = n
	}
	err = rows.Err()
	return st, err
}

// ListStagedPlans returns cve_id and plan_json for all staged strategies.
func (s *Store) ListStagedPlans(ctx context.Context) (cveIDs []string, err error) {
	defer func() { s.trace("ListStagedPlans", err, "returned", len(cveIDs)) }()
	rows, err := s.db.QueryContext(ctx, `SELECT cve_id FROM plans WHERE strategy='staged' ORDER BY updated_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			return nil, err
		}
		cveIDs = append(cveIDs, id)
	}
	err = rows.Err()
	return cveIDs, err
}

func (s *Store) GetPlanJSON(ctx context.Context, cveID string) (data []byte, err error) {
	defer func() {
		n := 0
		if data != nil {
			n = len(data)
		}
		s.trace("GetPlanJSON", err, "cve_id", cveID, "plan_bytes", n)
	}()
	var pj string
	err = s.db.QueryRowContext(ctx, `SELECT plan_json FROM plans WHERE cve_id=?`, cveID).Scan(&pj)
	if err != nil {
		return nil, err
	}
	return []byte(pj), nil
}

// ListPlansByCVEIDs loads plan_json for given cve ids (staged only).
func (s *Store) ListPlansByCVEIDs(ctx context.Context, ids []string) (out [][]byte, err error) {
	defer func() { s.trace("ListPlansByCVEIDs", err, "ids", len(ids), "returned", len(out)) }()
	if len(ids) == 0 {
		return nil, fmt.Errorf("empty ids")
	}
	for _, id := range ids {
		var st string
		var pj string
		qerr := s.db.QueryRowContext(ctx, `SELECT strategy, plan_json FROM plans WHERE cve_id=?`, id).Scan(&st, &pj)
		if qerr != nil {
			continue
		}
		if st != "staged" {
			continue
		}
		out = append(out, []byte(pj))
	}
	if len(out) == 0 {
		err = sql.ErrNoRows
		return nil, err
	}
	err = nil
	return out, nil
}
