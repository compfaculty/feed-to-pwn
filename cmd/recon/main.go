package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"log"
	"os"

	"feed-to-pwn/internal/executor"
	"feed-to-pwn/internal/planner"
)

func main() {
	var (
		plansPath   = flag.String("plans", "", "Input JSON path (recon-planner output: array of ExecutionPlan)")
		stdinPlans  = flag.Bool("stdin-plans", false, "Read plans JSON from stdin")
		targetsPath = flag.String("targets", "", "Targets file (one per line; # comments allowed)")
		concurrency = flag.Int("concurrency", 4, "Parallel batches per step")
		batchSize   = flag.Int("batch-size", 1000, "Targets per batch list file")
		rateLimit   = flag.Int("rate-limit", 0, "If >0, caps masscan --rate= as min(this, plan max_rate_pps)")
		dryRun      = flag.Bool("dry-run", false, "Log argv only; passthrough survivors between steps")
		artifactDir = flag.String("artifact-dir", "", "If set, persist batch stdout/stderr under per-CVE dirs")
		jsonl       = flag.Bool("jsonl", false, "Emit JSONL events to stdout (use stderr for logs)")
		verbose     = flag.Bool("v", false, "Verbose per-IP fingerprint logs on stderr")
	)
	flag.Parse()

	logger := log.New(os.Stderr, "[recon] ", log.LstdFlags|log.Lmsgprefix)

	if *targetsPath == "" {
		logger.Fatal("require --targets <path>")
	}

	blob, err := readPlansInput(*plansPath, *stdinPlans)
	if err != nil {
		logger.Fatalf("plans input: %v", err)
	}

	targets, err := executor.ReadTargetsFile(*targetsPath)
	if err != nil {
		logger.Fatalf("targets file: %v", err)
	}

	opts := &executor.Options{
		Concurrency:  *concurrency,
		BatchSize:    *batchSize,
		RateLimitPPS: *rateLimit,
		DryRun:       *dryRun,
		ArtifactDir:  *artifactDir,
		Logger:       logger,
		Verbose:      *verbose,
	}
	if *jsonl {
		opts.JSONL = os.Stdout
	}

	ctx := context.Background()

	var plans []planner.ExecutionPlan
	if err := json.Unmarshal(blob, &plans); err != nil {
		logger.Fatalf("invalid plans json: %v", err)
	}

	for _, plan := range plans {
		res, err := executor.ExecutePlan(ctx, plan, targets, opts)
		if err != nil {
			logger.Printf("cve=%s error=%v", plan.CVEID, err)
			continue
		}
		if res.Skipped {
			continue
		}
		logger.Printf("cve=%s done steps=%d survivors=%d fallbacks=%d", res.CVEID, res.StepsExecuted, len(res.FinalSurvivors), res.FallbacksRun)
	}
}

func readPlansInput(plansPath string, stdinPlans bool) ([]byte, error) {
	if stdinPlans && plansPath != "" {
		return nil, errors.New("cannot use both --stdin-plans and --plans")
	}
	if stdinPlans {
		return io.ReadAll(os.Stdin)
	}
	if plansPath == "" {
		return nil, errors.New("provide --plans <file> or --stdin-plans")
	}
	return os.ReadFile(plansPath)
}
