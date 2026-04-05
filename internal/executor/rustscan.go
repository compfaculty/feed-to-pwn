package executor

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"

	"feed-to-pwn/internal/planner"
)

var (
	// RustScan `-g` greppable output format (see src/main.rs):
	//   127.0.0.1 -> [80,443]
	// Ports are comma-separated inside brackets. This is Nmap-style-ish but not identical.
	rustscanIPAndPortsSep = "->"
)

// ParseRustscanGreppableLines extracts host:port survivors from RustScan greppable output.
// Expected line format:
//   <ip> -> [<p1>,<p2>,...]
func ParseRustscanGreppableLines(stdout []byte) ([]string, error) {
	seen := map[string]struct{}{}
	var out []string

	sc := bufio.NewScanner(bytes.NewReader(stdout))
	// Keep in sync with masscan/httpx parsers' intent: tolerate long lines.
	const maxLine = 64 << 20
	buf := make([]byte, 0, 64*1024)
	sc.Buffer(buf, maxLine)

	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || !strings.Contains(line, rustscanIPAndPortsSep) {
			continue
		}

		parts := strings.SplitN(line, rustscanIPAndPortsSep, 2)
		if len(parts) != 2 {
			continue
		}
		host := strings.TrimSpace(parts[0])
		if host == "" {
			continue
		}

		// Example RHS: "[80,443]" (possibly with spaces).
		rhs := strings.TrimSpace(parts[1])
		lbr := strings.IndexByte(rhs, '[')
		rbr := strings.LastIndexByte(rhs, ']')
		if lbr < 0 || rbr < 0 || rbr <= lbr {
			continue
		}
		portsCSV := strings.TrimSpace(rhs[lbr+1 : rbr])
		if portsCSV == "" {
			continue
		}

		for _, seg := range strings.Split(portsCSV, ",") {
			seg = strings.TrimSpace(seg)
			if seg == "" {
				continue
			}
			p, err := strconv.Atoi(seg)
			if err != nil || p <= 0 || p > 65535 {
				continue
			}

			hp := hostPort(host, p)
			if _, ok := seen[hp]; ok {
				continue
			}
			seen[hp] = struct{}{}
			out = append(out, hp)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	sort.Strings(out)
	return out, nil
}

func portsToCommaList(ports []int) string {
	if len(ports) == 0 {
		return ""
	}
	out := make([]string, 0, len(ports))
	for _, p := range ports {
		if p <= 0 || p > 65535 {
			continue
		}
		out = append(out, strconv.Itoa(p))
	}
	return strings.Join(out, ",")
}

func dedupeSortStrings(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	var out []string
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// runRustscanBatches runs RustScan for a single plan step.
// It mimics runStepBatches concurrency/batching/artifacts/JSONL events, but uses RustScan argv and
// doesn't attempt to make its stdout compatible with masscan's JSONL.
func runRustscanBatches(
	ctx context.Context,
	cveID string,
	stepIdx int,
	step planner.PlanStep,
	targets []string,
	opts *Options,
	workRoot string,
	conc int,
	ports []int,
	rustscanBin string,
) (stdoutAll []byte, hadError bool, err error) {
	bsize := 1000
	if opts != nil {
		bsize = opts.batchSize()
	}
	batches := chunkStrings(targets, bsize)
	if len(batches) == 0 {
		batches = [][]string{targets}
	}

	portSpec := portsToCommaList(ports)
	if strings.TrimSpace(portSpec) == "" {
		return nil, false, fmt.Errorf("rustscan: empty ports spec")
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
			body := normalizeBatchList(step.Tool, batch) // expects "masscan" => addresses only
			if werr := os.WriteFile(listPath, []byte(strings.Join(body, "\n")+"\n"), 0o600); werr != nil {
				mu.Lock()
				if setupErr == nil {
					setupErr = fmt.Errorf("write batch list: %w", werr)
				}
				mu.Unlock()
				return
			}

			argv := []string{
				rustscanBin,
				"--no-config",
				"-a", listPath,
				"-p", portSpec,
				"-g",
				"--no-banner",
				"--scripts", "none",
			}

			if opts != nil && opts.JSONL != nil {
				writeJSONL(opts.JSONL, jsonlEvent{
					Event:      "step_start",
					CVEID:      cveID,
					Tool:       step.Tool, // keep logical tool name stable for existing parsers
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

			if runErr != nil && opts != nil && opts.Logger != nil {
				opts.Logger.Printf("event=batch_error cve_id=%s step=%d batch=%d exit=%d stderr=%s",
					cveID, stepIdx, bi, exit, truncate(errBuf.String(), 384))
			}

			if opts != nil && opts.ArtifactDir != "" {
				_ = dumpArtifact(workRoot, stepIdx, bi, -1, outBuf.Bytes(), errBuf.Bytes(), exit)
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
