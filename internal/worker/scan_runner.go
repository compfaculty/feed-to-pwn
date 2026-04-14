package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"strings"
	"sync"
	"time"

	"feed-to-pwn/internal/executor"
	"feed-to-pwn/internal/parser"
	"feed-to-pwn/internal/planner"
	"feed-to-pwn/internal/storage"
)

// ScanRunner executes stored plans against targets with optional service cache.
type ScanRunner struct {
	Store              *storage.Store
	DefaultTargetsPath string
	HostCacheTTL       time.Duration
	Concurrency        int
	BatchSize          int
	RateLimitPPS       int
	ArtifactDir        string
	MaxAttempts        int
	RetryDelay         time.Duration
	Logger             *log.Logger
	Verbose            bool
}

type scanJobBody struct {
	CVEIDs  []string `json:"cve_ids"`
	DryRun  bool     `json:"dry_run"`
	Targets string   `json:"targets,omitempty"`
}

type jsonlScanSink struct {
	mu    sync.Mutex
	buf   bytes.Buffer
	ctx   context.Context
	store *storage.Store
	jobID string
}

func (w *jsonlScanSink) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf.Write(p)
	for {
		data := w.buf.Bytes()
		idx := bytes.IndexByte(data, '\n')
		if idx < 0 {
			break
		}
		line := bytes.TrimSpace(data[:idx])
		w.buf.Next(idx + 1)
		if len(line) == 0 {
			continue
		}
		var raw json.RawMessage
		if err := json.Unmarshal(line, &raw); err != nil {
			raw = json.RawMessage(line)
		}
		if err := w.store.AppendScanEvent(w.ctx, w.jobID, raw); err != nil {
			return 0, fmt.Errorf("append scan event %s: %w", w.jobID, err)
		}
	}
	return len(p), nil
}

// RunJob loads job config, runs ExecutePlan per CVE plan, updates job status.
func (r *ScanRunner) RunJob(ctx context.Context, jobID string) error {
	if r.Store == nil {
		return fmt.Errorf("nil store")
	}
	j, err := r.Store.GetScanJob(ctx, jobID)
	if err != nil {
		return err
	}
	var body scanJobBody
	if j.ConfigJSON != "" {
		_ = json.Unmarshal([]byte(j.ConfigJSON), &body)
	}
	if len(body.CVEIDs) == 0 {
		now := time.Now().UTC()
		_ = r.Store.UpdateScanJob(ctx, jobID, "failed", "no cve_ids in job", nil, &now)
		return fmt.Errorf("no cve_ids")
	}

	targetLines, err := r.resolveTargets(body)
	if err != nil {
		now := time.Now().UTC()
		_ = r.Store.UpdateScanJob(ctx, jobID, "failed", err.Error(), nil, &now)
		return err
	}

	lg := r.Logger
	if lg == nil {
		lg = log.Default()
	}
	if r.Verbose {
		lg.Printf("job_begin id=%s status=running cves=%d targets=%d dry_run=%v", jobID, len(body.CVEIDs), len(targetLines), body.DryRun)
	}

	started := time.Now().UTC()
	ok, attempt, err := r.Store.MarkScanJobRunning(ctx, jobID, started)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("job %s not queueable", jobID)
	}
	if r.Verbose {
		lg.Printf("job_attempt id=%s attempt=%d", jobID, attempt)
	}

	planJSONs, err := r.Store.ListPlansByCVEIDs(ctx, body.CVEIDs)
	if err != nil {
		fin := time.Now().UTC()
		_ = r.Store.UpdateScanJob(ctx, jobID, "failed", "no staged plans for requested cve_ids", &started, &fin)
		return err
	}

	cache := NewStoreServiceCache(r.Store, r.HostCacheTTL)
	sink := &jsonlScanSink{ctx: ctx, store: r.Store, jobID: jobID}
	mw := io.MultiWriter(sink)
	opts := &executor.Options{
		ServiceCache: cache,
		Concurrency:  r.Concurrency,
		BatchSize:    r.BatchSize,
		RateLimitPPS: r.RateLimitPPS,
		DryRun:       body.DryRun,
		ArtifactDir:  r.ArtifactDir,
		JSONL:        mw,
		Logger:       lg,
		Verbose:      r.Verbose,
	}

	var runErr error
	for _, pj := range planJSONs {
		var plan planner.ExecutionPlan
		if err := json.Unmarshal(pj, &plan); err != nil {
			runErr = err
			break
		}
		if r.Verbose {
			lg.Printf("plan_run job=%s cve=%s", jobID, plan.CVEID)
		}
		res, err := executor.ExecutePlan(ctx, plan, targetLines, opts)
		if err != nil {
			runErr = err
			break
		}
		if r.Verbose {
			lg.Printf("plan_done job=%s cve=%s steps=%d skipped=%v survivors=%d reason=%q",
				jobID, res.CVEID, res.StepsExecuted, res.Skipped, len(res.FinalSurvivors), res.Reason)
		}
		if err := r.Store.AppendScanEvent(ctx, jobID, map[string]any{
			"event":   "plan_done",
			"cve_id":  res.CVEID,
			"skipped": res.Skipped,
			"reason":  res.Reason,
			"steps":   res.StepsExecuted,
		}); err != nil {
			runErr = fmt.Errorf("append plan_done event: %w", err)
			break
		}
	}

	fin := time.Now().UTC()
	if runErr != nil {
		maxAttempts := r.MaxAttempts
		if maxAttempts < 1 {
			maxAttempts = 2
		}
		if attempt < maxAttempts {
			msg := fmt.Sprintf("attempt %d/%d failed: %v", attempt, maxAttempts, runErr)
			if _, rerr := r.Store.MarkScanJobRetryable(ctx, jobID, msg); rerr != nil {
				_ = r.Store.UpdateScanJob(ctx, jobID, "failed", msg+"; retry mark: "+rerr.Error(), &started, &fin)
				return runErr
			}
			if d := r.RetryDelay; d > 0 {
				select {
				case <-ctx.Done():
				case <-time.After(d):
				}
			}
			return runErr
		}
		if r.Verbose {
			lg.Printf("job_failed id=%s err=%v", jobID, runErr)
		}
		_ = r.Store.UpdateScanJob(ctx, jobID, "failed", runErr.Error(), &started, &fin)
		return runErr
	}

	if !body.DryRun {
		if r.Verbose {
			lg.Printf("correlate_begin job=%s", jobID)
		}
		if _, err := parser.CorrelateJobFindings(ctx, r.Store, jobID); err != nil {
			if r.Verbose {
				lg.Printf("job_failed id=%s err=correlator: %v", jobID, err)
			}
			_ = r.Store.UpdateScanJob(ctx, jobID, "failed", "correlator: "+err.Error(), &started, &fin)
			return err
		}
	}
	_ = r.Store.UpdateScanJob(ctx, jobID, "succeeded", "", &started, &fin)
	if r.Verbose {
		lg.Printf("job_succeeded id=%s", jobID)
	}
	return nil
}

func (r *ScanRunner) resolveTargets(body scanJobBody) ([]string, error) {
	raw := strings.TrimSpace(body.Targets)
	if raw != "" {
		var lines []string
		for _, line := range strings.Split(raw, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			lines = append(lines, line)
		}
		if len(lines) == 0 {
			return nil, fmt.Errorf("inline targets empty")
		}
		return lines, nil
	}
	if strings.TrimSpace(r.DefaultTargetsPath) == "" {
		return nil, fmt.Errorf("no TARGETS_PATH and no inline targets")
	}
	return executor.ReadTargetsFile(r.DefaultTargetsPath)
}
