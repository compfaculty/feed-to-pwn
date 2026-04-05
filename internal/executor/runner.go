package executor

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"

	"feed-to-pwn/internal/planner"
)

// RunResult summarizes execution of one CVE plan.
type RunResult struct {
	CVEID          string
	Skipped        bool
	Reason         string
	FinalSurvivors []string
	StepsExecuted  int
	FallbacksRun   int
}

// ExecutePlan runs a single ExecutionPlan. initialTargets are IPs/CIDRs/hostnames
// for the first (masscan) stage. Uses ctx for subprocess cancellation.
func ExecutePlan(ctx context.Context, plan planner.ExecutionPlan, initialTargets []string, opts *Options) (*RunResult, error) {
	var logger *log.Logger
	if opts != nil {
		logger = opts.Logger
	}
	logf := func(format string, args ...interface{}) {
		if logger != nil {
			logger.Printf(format, args...)
		}
	}

	res := &RunResult{CVEID: plan.CVEID}

	if strings.TrimSpace(plan.CVEID) == "" {
		return res, fmt.Errorf("plan missing cve_id")
	}

	if plan.Strategy == "non_network" {
		res.Skipped = true
		res.Reason = plan.Reason
		logf("event=skip_non_network cve_id=%s reason=%q", plan.CVEID, plan.Reason)
		if opts != nil {
			writeJSONL(opts.JSONL, jsonlEvent{Event: "skip_non_network", CVEID: plan.CVEID, Msg: plan.Reason})
		}
		return res, nil
	}

	if err := planner.ValidatePlan(plan); err != nil {
		return res, err
	}
	if len(plan.Steps) == 0 {
		return res, fmt.Errorf("staged plan has no steps")
	}

	// Optional port-discovery backend:
	// - Prefer `masscan` when present (existing behavior).
	// - If `masscan` is missing, fall back to `rustscan` at runtime.
		_, masscanLookErr := exec.LookPath("masscan")
	rustscanBin, rustscanLookErr := exec.LookPath("rustscan")
	useRustscanForMasscan := masscanLookErr != nil && rustscanLookErr == nil

	ratePPS := effectiveRatePPS(0, plan.RiskControls.MaxRatePPS)
	conc := effectiveConcurrency(4, plan.RiskControls.MaxConcurrency)
	if opts != nil {
		ratePPS = effectiveRatePPS(opts.RateLimitPPS, plan.RiskControls.MaxRatePPS)
		conc = effectiveConcurrency(opts.concurrency(), plan.RiskControls.MaxConcurrency)
	}

	workRoot, cleanup, err := prepareWorkRoot(plan.CVEID, opts)
	if err != nil {
		return res, err
	}
	if cleanup != nil {
		defer cleanup()
	}

	if len(initialTargets) == 0 {
		logf("event=no_targets cve_id=%s", plan.CVEID)
		if opts != nil {
			writeJSONL(opts.JSONL, jsonlEvent{Event: "no_targets", CVEID: plan.CVEID, Msg: "empty target list"})
		}
		return res, nil
	}

	surviving := append([]string(nil), initialTargets...)
	var masscanSurvivors []string

	for si := range plan.Steps {
		step := plan.Steps[si]
		if err := validateStepAgainstRisk(step, plan.RiskControls); err != nil {
			return res, fmt.Errorf("step %d: %w", si, err)
		}

		tool := strings.ToLower(strings.TrimSpace(step.Tool))
		var stdoutAll []byte
		var hadErr bool
		var runErr error
		var httpxCachedURLs []string
		var masscanUsedRustscan bool
		var cachedMasscanHostPorts []string

		switch tool {
		case "masscan":
			ports := MasscanPortsFromPlan(plan)
			cold := surviving
			var synth [][]byte
			if opts != nil && opts.ServiceCache != nil && len(ports) > 0 {
				cold, synth = partitionMasscanTargets(ctx, surviving, ports, opts.ServiceCache)
			}
			masscanUsedRustscan = useRustscanForMasscan

			if masscanUsedRustscan {
				if strings.TrimSpace(rustscanBin) == "" {
					return res, fmt.Errorf("step %d: rustscan fallback enabled but binary not found", si)
				}
				// RustScan stdout isn't compatible with ParseMasscanJSONLines.
				// We keep cached synth rows by parsing them separately.
				if len(synth) > 0 {
					synthOut := mergeMasscanStdout(synth, nil)
					var cacheParseErr error
					cachedMasscanHostPorts, cacheParseErr = ParseMasscanJSONLines(synthOut)
					if cacheParseErr != nil {
						return res, fmt.Errorf("step %d parse masscan synth cache: %w", si, cacheParseErr)
					}
				}

				if len(cold) > 0 {
					stdoutAll, hadErr, runErr = runRustscanBatches(ctx, plan.CVEID, si, step, cold, opts, workRoot, conc, ports, rustscanBin)
					if runErr != nil {
						return res, fmt.Errorf("step %d: %w", si, runErr)
					}
				}
			} else {
				if len(cold) > 0 {
					stdoutAll, hadErr, runErr = runStepBatches(ctx, plan.CVEID, si, -1, step, cold, opts, workRoot, conc, ratePPS)
					if runErr != nil {
						return res, fmt.Errorf("step %d: %w", si, runErr)
					}
				}
				stdoutAll = mergeMasscanStdout(synth, stdoutAll)
			}
		case "httpx":
			forProbe := surviving
			if opts != nil && opts.ServiceCache != nil {
				forProbe, httpxCachedURLs = partitionHttpxTargets(ctx, surviving, opts.ServiceCache)
			}
			if len(forProbe) > 0 {
				stdoutAll, hadErr, runErr = runStepBatches(ctx, plan.CVEID, si, -1, step, forProbe, opts, workRoot, conc, ratePPS)
				if runErr != nil {
					return res, fmt.Errorf("step %d: %w", si, runErr)
				}
			}
		default:
			stdoutAll, hadErr, runErr = runStepBatches(ctx, plan.CVEID, si, -1, step, surviving, opts, workRoot, conc, ratePPS)
			if runErr != nil {
				return res, fmt.Errorf("step %d: %w", si, runErr)
			}
		}

		var next []string
		var parseErr error
		switch tool {
		case "masscan":
			if masscanUsedRustscan {
				live, err := ParseRustscanGreppableLines(stdoutAll)
				if err != nil {
					return res, fmt.Errorf("step %d parse rustscan: %w", si, err)
				}
				next = dedupeSortStrings(append(append([]string(nil), cachedMasscanHostPorts...), live...))
			} else {
				next, parseErr = ParseMasscanJSONLines(stdoutAll)
				if parseErr != nil {
					return res, fmt.Errorf("step %d parse masscan: %w", si, parseErr)
				}
			}
			masscanSurvivors = append([]string(nil), next...)
		case "httpx":
			next, parseErr = ParseHttpxJSONLines(stdoutAll)
			if parseErr != nil {
				return res, fmt.Errorf("step %d parse httpx: %w", si, parseErr)
			}
			next = mergeURLDedupe(next, httpxCachedURLs)
			if opts != nil && opts.ServiceCache != nil && !opts.DryRun {
				if err := PutHttpxJSONLinesToCache(ctx, opts.ServiceCache, stdoutAll); err != nil {
					return res, fmt.Errorf("step %d cache put: %w", si, err)
				}
			}
		case "nmap":
			if !hadErr {
				next = append([]string(nil), surviving...)
			}
		case "nuclei":
			next = nil
		default:
			return res, fmt.Errorf("step %d: unsupported tool %q", si, step.Tool)
		}

		if opts != nil && opts.JSONL != nil && !hadErr {
			switch tool {
			case "masscan":
				emitMasscanFamilyCorrelationEvents(opts.JSONL, plan.CVEID, si, stdoutAll)
			case "httpx":
				emitHttpxCorrelationEvents(opts.JSONL, plan.CVEID, si, stdoutAll)
			case "nmap":
				emitNmapCorrelationEvents(opts.JSONL, plan.CVEID, si, stdoutAll)
			}
		}

		// Dry-run: passthrough input list so later steps still log argv (approximate chain).
		if opts != nil && opts.DryRun && tool != "nuclei" {
			next = append([]string(nil), surviving...)
			if tool == "masscan" {
				masscanSurvivors = append([]string(nil), next...)
			}
			hadErr = false
		}

		if opts != nil {
			writeJSONL(opts.JSONL, jsonlEvent{
				Event:        "step_end",
				CVEID:        plan.CVEID,
				Tool:         step.Tool,
				Step:         si,
				SurvivorsOut: len(next),
				Msg:          batchErrNote(hadErr),
			})
		}
		if opts != nil && opts.Verbose && opts.Logger != nil {
			logVerboseStepFingerprint(opts.Logger, plan.CVEID, si, step.Tool, surviving, next, opts.verboseMaxTargets())
		}

		// After fingerprint step (httpx or nmap), optionally run fallbacks on masscan survivors.
		if si == 1 && len(plan.Fallbacks) > 0 && (tool == "httpx" || tool == "nmap") {
			need := hadErr || len(next) == 0
			if need {
				for fi, fb := range plan.Fallbacks {
					if err := validateStepAgainstRisk(fb, plan.RiskControls); err != nil {
						logf("event=fallback_invalid cve_id=%s idx=%d err=%v", plan.CVEID, fi, err)
						continue
					}
					_, errFB, runErr := runStepBatches(ctx, plan.CVEID, si, fi, fb, masscanSurvivors, opts, workRoot, conc, ratePPS)
					if runErr != nil {
						return res, fmt.Errorf("fallback %d: %w", fi, runErr)
					}
					if !errFB {
						next = NucleiTargetsFromHostPorts(append([]string(nil), masscanSurvivors...))
						res.FallbacksRun++
						logf("event=fallback_ok cve_id=%s idx=%d tool=%s", plan.CVEID, fi, fb.Tool)
						if opts != nil {
							writeJSONL(opts.JSONL, jsonlEvent{Event: "fallback_ok", CVEID: plan.CVEID, FallbackIndex: fi, Tool: fb.Tool})
						}
						break
					}
					logf("event=fallback_fail cve_id=%s idx=%d tool=%s", plan.CVEID, fi, fb.Tool)
				}
			}
		}

		if tool == "nmap" && !hadErr && len(next) > 0 {
			next = NucleiTargetsFromHostPorts(next)
		}

		logf("event=step_done cve_id=%s step=%d tool=%s survivors=%d had_err=%v", plan.CVEID, si, step.Tool, len(next), hadErr)

		surviving = next
		res.StepsExecuted++
		res.FinalSurvivors = append([]string(nil), surviving...)

		if tool != "nuclei" && len(surviving) == 0 {
			logf("event=pipeline_stop_empty cve_id=%s after_step=%d", plan.CVEID, si)
			if opts != nil {
				writeJSONL(opts.JSONL, jsonlEvent{Event: "pipeline_stop_empty", CVEID: plan.CVEID, Step: si})
			}
			return res, nil
		}
	}

	return res, nil
}

func batchErrNote(hadErr bool) string {
	if hadErr {
		return "batch_exits_nonzero"
	}
	return ""
}

func prepareWorkRoot(cveID string, opts *Options) (root string, cleanup func(), err error) {
	safe := strings.ReplaceAll(strings.TrimSpace(cveID), string(filepath.Separator), "_")
	if opts != nil && opts.ArtifactDir != "" {
		root = filepath.Join(opts.ArtifactDir, safe)
		if err := os.MkdirAll(root, 0o755); err != nil {
			return "", nil, fmt.Errorf("artifact dir: %w", err)
		}
		return root, nil, nil
	}
	td, err := os.MkdirTemp("", "recon-exec-*")
	if err != nil {
		return "", nil, err
	}
	return td, func() { _ = os.RemoveAll(td) }, nil
}

func runStepBatches(
	ctx context.Context,
	cveID string,
	stepIdx int,
	fallbackIdx int,
	step planner.PlanStep,
	targets []string,
	opts *Options,
	workRoot string,
	conc int,
	ratePPS int,
) (stdoutAll []byte, hadError bool, err error) {
	bsize := 1000
	if opts != nil {
		bsize = opts.batchSize()
	}
	batches := chunkStrings(targets, bsize)
	if len(batches) == 0 {
		batches = [][]string{targets}
	}

	sem := make(chan struct{}, conc)
	outs := make([][]byte, len(batches))
	batchFailed := make([]bool, len(batches))
	var wg sync.WaitGroup
	var mu sync.Mutex
	var setupErr error

	for bi, batch := range batches {
		bi := bi
		batch := batch
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case <-ctx.Done():
				mu.Lock()
				if setupErr == nil {
					setupErr = ctx.Err()
				}
				mu.Unlock()
				return
			case sem <- struct{}{}:
			}
			defer func() { <-sem }()

			listPath := filepath.Join(workRoot, fmt.Sprintf("step%02d_batch%04d.targets", stepIdx, bi))
			if fallbackIdx >= 0 {
				listPath = filepath.Join(workRoot, fmt.Sprintf("step%02d_fb%d_batch%04d.targets", stepIdx, fallbackIdx, bi))
			}
			body := normalizeBatchList(step.Tool, batch)
			if werr := os.WriteFile(listPath, []byte(strings.Join(body, "\n")+"\n"), 0o600); werr != nil {
				mu.Lock()
				if setupErr == nil {
					setupErr = fmt.Errorf("write batch list: %w", werr)
				}
				mu.Unlock()
				return
			}

			var argv []string
			var aerr error
			if opts != nil && opts.DryRun {
				argv, aerr = previewArgv(step, listPath, ratePPS)
			} else {
				_, argv, aerr = buildExec(step, listPath, ratePPS)
			}
			if aerr != nil {
				mu.Lock()
				if setupErr == nil {
					setupErr = aerr
				}
				mu.Unlock()
				return
			}

			if opts != nil && opts.JSONL != nil {
				writeJSONL(opts.JSONL, jsonlEvent{
					Event:      "step_start",
					CVEID:      cveID,
					Tool:       step.Tool,
					Step:       stepIdx,
					Batch:      bi,
					BatchTotal: len(batches),
					DryRun:     opts.DryRun,
					Argv:       argv,
					Msg:        step.Purpose,
				})
			}

			if opts != nil && opts.Logger != nil {
				opts.Logger.Printf("event=exec cve_id=%s step=%d batch=%d/%d tool=%s argv=%q", cveID, stepIdx, bi+1, len(batches), step.Tool, argv)
			}

			if opts != nil && opts.DryRun {
				return
			}

			cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
			var outBuf, errBuf bytes.Buffer
			cmd.Stdout = &outBuf
			cmd.Stderr = &errBuf

			runErr := cmd.Run()
			exit := 0
			if runErr != nil {
				if ee, ok := runErr.(*exec.ExitError); ok && ee.ProcessState != nil {
					exit = ee.ExitCode()
				} else {
					exit = -1
				}
			}

			mu.Lock()
			outs[bi] = outBuf.Bytes()
			batchFailed[bi] = runErr != nil
			mu.Unlock()

			// Persist nuclei JSONL matches into scan_events (via opts.JSONL) so they can be correlated into findings later.
			if opts != nil && opts.JSONL != nil && strings.ToLower(strings.TrimSpace(step.Tool)) == "nuclei" {
				sc := bufio.NewScanner(bytes.NewReader(outBuf.Bytes()))
				buf := make([]byte, 0, 64*1024)
				sc.Buffer(buf, 64<<20)
				for sc.Scan() {
					line := bytes.TrimSpace(sc.Bytes())
					if len(line) == 0 {
						continue
					}
					var raw json.RawMessage
					if err := json.Unmarshal(line, &raw); err != nil {
						continue
					}
					ev := map[string]any{
						"event": "nuclei_match",
						"cve_id": cveID,
						"step":  stepIdx,
						"batch": bi,
						"match": raw,
					}
					b, err := json.Marshal(ev)
					if err != nil {
						continue
					}
					_, _ = opts.JSONL.Write(b)
					_, _ = opts.JSONL.Write([]byte("\n"))
				}
			}

			if runErr != nil && opts != nil && opts.Logger != nil {
				opts.Logger.Printf("event=batch_error cve_id=%s step=%d batch=%d exit=%d stderr=%s",
					cveID, stepIdx, bi, exit, truncate(errBuf.String(), 384))
			}

			if opts != nil && opts.ArtifactDir != "" {
				_ = dumpArtifact(workRoot, stepIdx, bi, fallbackIdx, outBuf.Bytes(), errBuf.Bytes(), exit)
			}

			if opts != nil {
				writeJSONL(opts.JSONL, jsonlEvent{
					Event:      "batch_end",
					CVEID:      cveID,
					Tool:       step.Tool,
					Step:       stepIdx,
					Batch:      bi,
					ExitCode:   exit,
					Err:        truncate(errBuf.String(), 256),
					BatchTotal: len(batches),
				})
			}
		}()
	}

	wg.Wait()

	hadError = anyTrue(batchFailed)
	stdoutAll = joinBatchStdout(outs)

	mu.Lock()
	se := setupErr
	mu.Unlock()
	if se != nil {
		return stdoutAll, hadError, se
	}

	return stdoutAll, hadError, nil
}

func anyTrue(bs []bool) bool {
	for _, b := range bs {
		if b {
			return true
		}
	}
	return false
}

func joinBatchStdout(outs [][]byte) []byte {
	var buf bytes.Buffer
	for i, o := range outs {
		buf.Write(o)
		if i < len(outs)-1 && len(outs) > 1 {
			buf.WriteByte('\n')
		}
	}
	return buf.Bytes()
}

func dumpArtifact(workRoot string, stepIdx, batchIdx, fallbackIdx int, stdout, stderr []byte, exit int) error {
	dir := filepath.Join(workRoot, fmt.Sprintf("step%02d_batch%04d", stepIdx, batchIdx))
	if fallbackIdx >= 0 {
		dir = filepath.Join(workRoot, fmt.Sprintf("step%02d_fb%d_batch%04d", stepIdx, fallbackIdx, batchIdx))
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	_ = os.WriteFile(filepath.Join(dir, "stdout.bin"), stdout, 0o600)
	_ = os.WriteFile(filepath.Join(dir, "stderr.bin"), stderr, 0o600)
	return os.WriteFile(filepath.Join(dir, "exitcode.txt"), []byte(fmt.Sprintf("%d\n", exit)), 0o600)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

func normalizeBatchList(tool string, batch []string) []string {
	t := strings.ToLower(strings.TrimSpace(tool))
	if t != "masscan" {
		return batch
	}
	out := make([]string, 0, len(batch))
	for _, line := range batch {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.Contains(line, "/") {
			out = append(out, line)
			continue
		}
		host, _, err := net.SplitHostPort(line)
		if err == nil && host != "" {
			out = append(out, host)
			continue
		}
		out = append(out, line)
	}
	return out
}

func chunkStrings(items []string, size int) [][]string {
	if size <= 0 {
		size = 1000
	}
	if len(items) == 0 {
		return nil
	}
	var out [][]string
	for i := 0; i < len(items); i += size {
		j := i + size
		if j > len(items) {
			j = len(items)
		}
		out = append(out, items[i:j])
	}
	return out
}
