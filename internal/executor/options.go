package executor

import (
	"io"
	"log"
)

// Options configures plan execution (batching, limits, logging).
type Options struct {
	// ServiceCache skips redundant masscan/httpx probes for fresh (ip,port) rows (optional).
	ServiceCache ServiceCache
	// Concurrency is parallel batch count within a step (default 4 if <=0).
	Concurrency int
	// BatchSize is targets per list file per subprocess (default 1000 if <=0).
	BatchSize int
	// RateLimitPPS, if >0, participates in min(cli, plan.risk_controls) for masscan --rate=.
	RateLimitPPS int
	DryRun       bool
	ArtifactDir  string
	JSONL        io.Writer
	Logger       *log.Logger
	Verbose      bool
	// VerboseMaxTargets caps per-step per-line fingerprint logs (default 200 if <=0).
	VerboseMaxTargets int
}

func (o *Options) concurrency() int {
	if o == nil || o.Concurrency <= 0 {
		return 4
	}
	return o.Concurrency
}

func (o *Options) batchSize() int {
	if o == nil || o.BatchSize <= 0 {
		return 1000
	}
	return o.BatchSize
}

func (o *Options) verboseMaxTargets() int {
	const defaultCap = 200
	if o == nil || o.VerboseMaxTargets <= 0 {
		return defaultCap
	}
	return o.VerboseMaxTargets
}
