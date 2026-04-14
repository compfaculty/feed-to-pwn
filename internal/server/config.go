package server

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config holds process-level settings for cmd/server (env-driven).
type Config struct {
	Listen          string
	DBPath          string
	FeedURL         string
	PollInterval    time.Duration
	HTTPTimeout     time.Duration
	TargetsPath     string
	EnableLLM       bool
	LLMTimeout      time.Duration
	ScanConcurrency int
	ScanJobWorkers  int
	ArtifactDir     string
	HostCacheTTL    time.Duration
	EnvFile         string
	RateLimitPPS    int
	BatchSize       int
	WebDir          string
	ScanMaxAttempts int
	ScanRetryDelay  time.Duration
	Verbose         bool
	VerboseDB       bool
}

func getEnv(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

// LoadFromEnv reads configuration after [config.LoadDotEnv] has run.
func LoadFromEnv() (*Config, error) {
	c := &Config{
		Listen:          getEnv("LISTEN", ":8080"),
		DBPath:          getEnv("DB_PATH", "feed-to-pwn.db"),
		FeedURL:         getEnv("FEED_URL", "https://cvefeed.io/rssfeed/severity/high.atom"),
		TargetsPath:     getEnv("TARGETS_PATH", "docs/targets.txt"),
		ArtifactDir:     os.Getenv("ARTIFACT_DIR"),
		EnvFile:         getEnv("ENV_FILE", ".env"),
		PollInterval:    10 * time.Minute,
		HTTPTimeout:     20 * time.Second,
		LLMTimeout:      25 * time.Second,
		HostCacheTTL:    48 * time.Hour,
		ScanConcurrency: 4,
		ScanJobWorkers:  2,
		BatchSize:       1000,
		WebDir:          getEnv("WEB_DIR", "web"),
		ScanMaxAttempts: 2,
		ScanRetryDelay:  5 * time.Second,
	}
	if v := os.Getenv("POLL_INTERVAL"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return nil, fmt.Errorf("POLL_INTERVAL: %w", err)
		}
		c.PollInterval = d
	}
	if v := os.Getenv("HTTP_TIMEOUT"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return nil, fmt.Errorf("HTTP_TIMEOUT: %w", err)
		}
		c.HTTPTimeout = d
	}
	if v := os.Getenv("LLM_TIMEOUT"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return nil, fmt.Errorf("LLM_TIMEOUT: %w", err)
		}
		c.LLMTimeout = d
	}
	if v := os.Getenv("HOST_CACHE_TTL"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return nil, fmt.Errorf("HOST_CACHE_TTL: %w", err)
		}
		c.HostCacheTTL = d
	}
	if v := os.Getenv("SCAN_CONCURRENCY"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return nil, fmt.Errorf("SCAN_CONCURRENCY must be a positive integer")
		}
		c.ScanConcurrency = n
	}
	if v := os.Getenv("SCAN_JOB_WORKERS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return nil, fmt.Errorf("SCAN_JOB_WORKERS must be a positive integer")
		}
		c.ScanJobWorkers = n
	}
	if v := os.Getenv("RATE_LIMIT_PPS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return nil, fmt.Errorf("RATE_LIMIT_PPS: %w", err)
		}
		c.RateLimitPPS = n
	}
	if v := os.Getenv("BATCH_SIZE"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return nil, fmt.Errorf("BATCH_SIZE must be a positive integer")
		}
		c.BatchSize = n
	}
	if v := os.Getenv("SCAN_MAX_ATTEMPTS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return nil, fmt.Errorf("SCAN_MAX_ATTEMPTS must be a positive integer")
		}
		c.ScanMaxAttempts = n
	}
	if v := os.Getenv("SCAN_RETRY_DELAY"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return nil, fmt.Errorf("SCAN_RETRY_DELAY: %w", err)
		}
		if d < 0 {
			return nil, fmt.Errorf("SCAN_RETRY_DELAY must be >= 0")
		}
		c.ScanRetryDelay = d
	}
	ev := strings.TrimSpace(strings.ToLower(os.Getenv("ENABLE_LLM")))
	c.EnableLLM = ev == "1" || ev == "true" || ev == "yes"

	v := strings.TrimSpace(strings.ToLower(os.Getenv("VERBOSE")))
	switch v {
	case "2":
		c.Verbose, c.VerboseDB = true, true
	case "1", "true", "yes":
		c.Verbose = true
	}
	vd := strings.TrimSpace(strings.ToLower(os.Getenv("VERBOSE_DB")))
	if vd == "1" || vd == "true" || vd == "yes" {
		c.Verbose = true
		c.VerboseDB = true
	}
	return c, nil
}
