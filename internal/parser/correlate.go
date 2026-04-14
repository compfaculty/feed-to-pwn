package parser

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"feed-to-pwn/internal/storage"
)

// CorrelateJobFindings scans scan_events for a job and inserts findings from nuclei, masscan,
// rustscan, httpx, and nmap correlation events.
func CorrelateJobFindings(ctx context.Context, st *storage.Store, jobID string) (inserted int, err error) {
	if st == nil {
		return 0, fmt.Errorf("nil store")
	}
	jobID = strings.TrimSpace(jobID)
	if jobID == "" {
		return 0, fmt.Errorf("empty job_id")
	}
	events, err := st.ListScanEventsJSON(ctx, jobID)
	if err != nil {
		return 0, err
	}
	state := &jobCorrelateState{
		httpxHaystacks: indexHttpxProbes(events),
		strictFP:       nucleiStrictFingerprint(),
	}
	for _, ev := range events {
		n, pErr := correlateOneEvent(ctx, st, jobID, ev, state)
		if pErr != nil {
			return inserted, pErr
		}
		inserted += n
	}
	nPromoted, pErr := promoteContextFindings(ctx, st, jobID, events, state)
	if pErr != nil {
		return inserted, pErr
	}
	inserted += nPromoted
	return inserted, nil
}

func correlateOneEvent(ctx context.Context, st *storage.Store, jobID string, raw json.RawMessage, state *jobCorrelateState) (int, error) {
	var peek struct {
		Event string `json:"event"`
	}
	if err := json.Unmarshal(raw, &peek); err != nil {
		return 0, nil
	}
	switch strings.TrimSpace(peek.Event) {
	case "nuclei_match":
		return correlateNucleiMatch(ctx, st, jobID, raw, state)
	case "masscan_open":
		return correlateMasscanOpen(ctx, st, jobID, raw)
	case "rustscan_open":
		return correlateRustscanOpen(ctx, st, jobID, raw)
	case "httpx_probe":
		return correlateHttpxProbe(ctx, st, jobID, raw)
	case "nmap_scan":
		return correlateNmapScan(ctx, st, jobID, raw)
	default:
		return 0, nil
	}
}
