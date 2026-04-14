package main

import (
	"context"
	"encoding/json"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"time"

	"github.com/google/uuid"

	"feed-to-pwn/internal/api"
	"feed-to-pwn/internal/config"
	"feed-to-pwn/internal/feed"
	"feed-to-pwn/internal/intel"
	"feed-to-pwn/internal/planner"
	"feed-to-pwn/internal/server"
	"feed-to-pwn/internal/storage"
	"feed-to-pwn/internal/worker"
)

func main() {
	logger := log.New(os.Stderr, "[server] ", log.LstdFlags|log.Lmsgprefix)
	verbose := flag.Bool("v", false, "verbose: planner summaries, job lifecycle, per-IP fingerprint logs")
	verboseDB := flag.Bool("vv", false, "very verbose: same as -v plus SQLite store operation logs")

	if err := config.LoadDotEnv(".env"); err != nil {
		logger.Fatalf("dotenv: %v", err)
	}
	cfg, err := server.LoadFromEnv()
	if err != nil {
		logger.Fatalf("config: %v", err)
	}
	if cfg.EnvFile != "" && cfg.EnvFile != ".env" {
		if err := config.LoadDotEnv(cfg.EnvFile); err != nil {
			logger.Fatalf("dotenv %s: %v", cfg.EnvFile, err)
		}
		cfg, err = server.LoadFromEnv()
		if err != nil {
			logger.Fatalf("config: %v", err)
		}
	}
	flag.Parse()
	if *verboseDB {
		cfg.Verbose = true
		cfg.VerboseDB = true
	}
	if *verbose {
		cfg.Verbose = true
	}

	// CPU auto-tune:
	// - `ScanJobWorkers` limits concurrently running scan jobs from the queue.
	// - `ScanConcurrency` limits concurrent tool batches within each job step.
	// Policy: env values for these knobs are overridden by NumCPU()-derived values.
	cores := runtime.NumCPU()
	jobWorkers := cores / 2
	if jobWorkers < 1 {
		jobWorkers = 1
	}
	scanConc := cores / jobWorkers
	if scanConc < 1 {
		scanConc = 1
	}
	cfg.ScanJobWorkers = jobWorkers
	cfg.ScanConcurrency = scanConc
	logger.Printf("cpu_autosize cores=%d scan_job_workers=%d scan_concurrency=%d", cores, cfg.ScanJobWorkers, cfg.ScanConcurrency)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	db, err := storage.Open(ctx, cfg.DBPath)
	if err != nil {
		logger.Fatalf("db: %v", err)
	}
	defer db.Close()

	store := storage.New(db)
	if cfg.VerboseDB {
		store.SetDBTrace(logger, true)
	}

	httpCl := feed.NewHTTPClient(cfg.HTTPTimeout)
	pipeline := intel.NewPipeline(httpCl, logger)

	plannerSvc := &planner.Service{Logger: logger}
	if cfg.EnableLLM {
		plannerSvc.EnableLLM = true
		plannerSvc.Refiner = &planner.OpenAIRefiner{
			APIKey: os.Getenv("OPENAI_API_KEY"),
			Model:  "gpt-4.1-mini",
		}
	}

	feedSync := &worker.FeedSync{
		Pipeline:   pipeline,
		Planner:    plannerSvc,
		Store:      store,
		Logger:     logger,
		FeedURL:    cfg.FeedURL,
		LLMTimeout: cfg.LLMTimeout,
		Verbose:    cfg.Verbose,
	}

	jobCh := make(chan string, 64)
	var workersWG sync.WaitGroup

	enqueueJob := func(jobID string) {
		select {
		case <-ctx.Done():
			return
		case jobCh <- jobID:
			return
		}
	}

	feedSync.OnStagedPlans = func(cveIDs []string) {
		if len(cveIDs) == 0 {
			return
		}
		id := uuid.NewString()
		cfgBytes, _ := json.Marshal(map[string]any{
			"cve_ids": cveIDs,
			"dry_run": false,
			"targets": "",
		})
		if err := store.CreateScanJob(context.Background(), id, "pending", string(cfgBytes)); err != nil {
			logger.Printf("auto_scan create job: %v", err)
			return
		}
		if ok, err := store.MarkScanJobQueued(context.Background(), id); err != nil {
			logger.Printf("auto_scan queue mark: %v", err)
			return
		} else if !ok {
			return
		}
		logger.Printf("auto_scan enqueue job_id=%s cves=%d", id, len(cveIDs))
		enqueueJob(id)
	}

	scanRunner := &worker.ScanRunner{
		Store:              store,
		DefaultTargetsPath: cfg.TargetsPath,
		HostCacheTTL:       cfg.HostCacheTTL,
		Concurrency:        cfg.ScanConcurrency,
		BatchSize:          cfg.BatchSize,
		RateLimitPPS:       cfg.RateLimitPPS,
		ArtifactDir:        cfg.ArtifactDir,
		MaxAttempts:        cfg.ScanMaxAttempts,
		RetryDelay:         cfg.ScanRetryDelay,
		Logger:             logger,
		Verbose:            cfg.Verbose,
	}

	if resumed, err := store.RequeueRunningScanJobs(ctx); err != nil {
		logger.Printf("resume running jobs: %v", err)
	} else if resumed > 0 {
		logger.Printf("resume running jobs: requeued=%d", resumed)
	}

	for i := 0; i < cfg.ScanJobWorkers; i++ {
		workersWG.Add(1)
		go func() {
			defer workersWG.Done()
			for id := range jobCh {
				if err := scanRunner.RunJob(ctx, id); err != nil {
					logger.Printf("scan job %s: %v", id, err)
				}
			}
		}()
	}

	// Durable dispatcher: load pending jobs from DB and enqueue them (pending->queued).
	go func() {
		t := time.NewTicker(2 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				jobs, err := store.ListScanJobsByStatus(ctx, "pending", 50)
				if err != nil {
					logger.Printf("dispatcher list pending: %v", err)
					continue
				}
				for _, j := range jobs {
					ok, err := store.MarkScanJobQueued(ctx, j.ID)
					if err != nil {
						logger.Printf("dispatcher mark queued job=%s: %v", j.ID, err)
						continue
					}
					if !ok {
						continue
					}
					enqueueJob(j.ID)
				}
			}
		}
	}()

	go func() {
		t := time.NewTicker(cfg.PollInterval)
		defer t.Stop()
		if err := feedSync.RunOnce(ctx); err != nil {
			logger.Printf("initial feed sync: %v", err)
		}
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if err := feedSync.RunOnce(ctx); err != nil {
					logger.Printf("feed sync: %v", err)
				}
			}
		}
	}()

	var webFS http.Handler
	webOK := false
	webAbs := cfg.WebDir
	if abs, err := filepath.Abs(cfg.WebDir); err == nil {
		webAbs = abs
	}
	webAllowed, webReason := server.WebDirAllowed(cfg.WebDir)
	if webAllowed {
		if fi, err := os.Stat(cfg.WebDir); err == nil && fi.IsDir() {
			webFS = http.FileServer(http.Dir(cfg.WebDir))
			webOK = true
		}
	}
	if webAllowed {
		logger.Printf("http_static web_dir=%q web_dir_abs=%q mounted=%t reason=%q", cfg.WebDir, webAbs, webOK, webReason)
	} else {
		logger.Printf("http_static web_dir=%q web_dir_abs=%q mounted=false reason=%q", cfg.WebDir, webAbs, webReason)
	}

	apiSrv := &api.Server{
		Store:      store,
		HostTTL:    cfg.HostCacheTTL,
		Logger:     logger,
		WebFS:      webFS,
		WebMountOK: webOK,
	}

	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           apiSrv.NewMux(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	go func() {
		logger.Printf("listening on %s db=%s", cfg.Listen, cfg.DBPath)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			logger.Fatalf("http: %v", err)
		}
	}()

	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdownCtx)
	close(jobCh)
	workersWG.Wait()
}
