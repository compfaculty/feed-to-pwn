package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"feed-to-pwn/internal/config"
	"feed-to-pwn/internal/feed"
	"feed-to-pwn/internal/intel"
)

func main() {
	var (
		feedURL      = flag.String("feed", "https://cvefeed.io/rssfeed/severity/high.atom", "Atom feed URL")
		pollInterval = flag.Duration("poll-interval", 10*time.Minute, "Feed polling interval")
		timeout      = flag.Duration("timeout", 20*time.Second, "HTTP timeout for feed/detail fetches")
		once         = flag.Bool("once", false, "Run one pass and exit")
		pretty       = flag.Bool("pretty", true, "Pretty-print JSON output")
		envFile      = flag.String("env-file", ".env", "Path to .env file for secrets/config")
	)
	flag.Parse()

	logger := log.New(os.Stderr, "[cveintel] ", log.LstdFlags|log.Lmsgprefix)
	if err := config.LoadDotEnv(*envFile); err != nil {
		logger.Fatalf("failed to load env file: %v", err)
	}
	client := feed.NewHTTPClient(*timeout)
	pipeline := intel.NewPipeline(client, logger)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if *once {
		if err := runOnce(ctx, pipeline, *feedURL, *pretty); err != nil {
			logger.Fatalf("run failed: %v", err)
		}
		return
	}

	ticker := time.NewTicker(*pollInterval)
	defer ticker.Stop()

	for {
		if err := runOnce(ctx, pipeline, *feedURL, *pretty); err != nil {
			logger.Printf("run failed: %v", err)
		}

		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func runOnce(ctx context.Context, p *intel.Pipeline, feedURL string, pretty bool) error {
	records, err := p.ProcessFeed(ctx, feedURL)
	if err != nil {
		return err
	}

	var (
		out []byte
	)
	if pretty {
		out, err = json.MarshalIndent(records, "", "  ")
	} else {
		out, err = json.Marshal(records)
	}
	if err != nil {
		return fmt.Errorf("marshal output: %w", err)
	}

	fmt.Println(string(out))
	return nil
}

