package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"time"

	"feed-to-pwn/internal/config"
	"feed-to-pwn/internal/intel"
	"feed-to-pwn/internal/planner"
)

func main() {
	var (
		inPath     = flag.String("in", "", "Input JSON file path (cveintel output)")
		outPath    = flag.String("out", "", "Output JSON file path (recon plans)")
		useStdin   = flag.Bool("stdin", false, "Read input JSON from stdin")
		pretty     = flag.Bool("pretty", true, "Pretty-print JSON output")
		enableLLM  = flag.Bool("enable-llm", false, "Enable optional OpenAI refinement")
		envFile    = flag.String("env-file", ".env", "Path to .env file")
		llmTimeout = flag.Duration("llm-timeout", 25*time.Second, "LLM refinement timeout")
	)
	flag.Parse()

	logger := log.New(os.Stderr, "[recon-planner] ", log.LstdFlags|log.Lmsgprefix)
	if err := config.LoadDotEnv(*envFile); err != nil {
		logger.Fatalf("failed to load env file: %v", err)
	}

	inputBlob, err := readInput(*inPath, *useStdin)
	if err != nil {
		logger.Fatalf("input error: %v", err)
	}

	var intelRecords []intel.ReconInput
	if err := json.Unmarshal(inputBlob, &intelRecords); err != nil {
		logger.Fatalf("invalid intel input json: %v", err)
	}

	svc := &planner.Service{
		Logger: logger,
	}
	if *enableLLM {
		apiKey := os.Getenv("OPENAI_API_KEY")
		hasKey := apiKey != ""
		masked := "missing"
		if hasKey {
			if len(apiKey) > 8 {
				masked = apiKey[:4] + "..." + apiKey[len(apiKey)-4:]
			} else {
				masked = "present"
			}
		}
		logger.Printf("llm enabled=true model=gpt-4.1-mini api_key=%s", masked)
		svc.EnableLLM = true
		svc.Refiner = &planner.OpenAIRefiner{
			APIKey: apiKey,
			Model:  "gpt-4.1-mini",
		}
	} else {
		logger.Printf("llm enabled=false (baseline rules only)")
	}

	ctx := context.Background()
	plans := make([]planner.ExecutionPlan, 0, len(intelRecords))
	for _, rec := range intelRecords {
		planCtx := ctx
		if *enableLLM {
			var cancel context.CancelFunc
			planCtx, cancel = context.WithTimeout(ctx, *llmTimeout)
			defer cancel()
		}
		p, err := svc.BuildPlan(planCtx, rec)
		if err != nil {
			logger.Printf("skip %s: %v", rec.CVEID, err)
			continue
		}
		plans = append(plans, p)
	}

	var out []byte
	if *pretty {
		out, err = json.MarshalIndent(plans, "", "  ")
	} else {
		out, err = json.Marshal(plans)
	}
	if err != nil {
		logger.Fatalf("marshal plans: %v", err)
	}

	if *outPath != "" {
		if err := os.WriteFile(*outPath, out, 0o644); err != nil {
			logger.Fatalf("write output file: %v", err)
		}
		return
	}

	fmt.Println(string(out))
}

func readInput(inPath string, useStdin bool) ([]byte, error) {
	if useStdin && inPath != "" {
		return nil, errors.New("cannot use both --stdin and --in")
	}
	if useStdin {
		return io.ReadAll(os.Stdin)
	}
	if inPath == "" {
		return nil, errors.New("provide --in <file> or --stdin")
	}
	return os.ReadFile(inPath)
}

