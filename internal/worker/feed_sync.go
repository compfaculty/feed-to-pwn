package worker

import (
	"context"
	"encoding/json"
	"log"
	"sort"
	"strings"
	"time"

	"feed-to-pwn/internal/intel"
	"feed-to-pwn/internal/planner"
	"feed-to-pwn/internal/storage"
)

// FeedSync runs one feed poll and persists intel + plans (same libraries as CLIs).
type FeedSync struct {
	Pipeline *intel.Pipeline
	Planner  *planner.Service
	Store    *storage.Store
	Logger   *log.Logger
	FeedURL  string
	LLMTimeout time.Duration
	Verbose    bool
	// OnStagedPlans is called once per successful RunOnce with staged CVE IDs whose plans were upserted.
	OnStagedPlans func(cveIDs []string)
}

// RunOnce fetches the feed, upserts CVE rows, builds plans, upserts plans; updates meta.
func (f *FeedSync) RunOnce(ctx context.Context) error {
	if f.Pipeline == nil || f.Store == nil {
		return nil
	}
	start := time.Now().UTC()
	records, err := f.Pipeline.ProcessFeed(ctx, f.FeedURL)
	if err != nil {
		_ = f.Store.MetaSet(ctx, "last_poll_finished_at", start.Format(time.RFC3339Nano))
		_ = f.Store.MetaSet(ctx, "last_poll_error", err.Error())
		return err
	}

	plannerSvc := f.Planner
	if plannerSvc == nil {
		plannerSvc = &planner.Service{Logger: f.Logger}
	}

	stagedSeen := map[string]struct{}{}
	for _, rec := range records {
		intelJSON, mErr := json.Marshal(rec)
		if mErr != nil {
			if f.Logger != nil {
				f.Logger.Printf("feed_sync marshal intel %s: %v", rec.CVEID, mErr)
			}
			continue
		}
		if err := f.Store.UpsertCVE(ctx, rec.CVEID, string(intelJSON)); err != nil && f.Logger != nil {
			f.Logger.Printf("feed_sync upsert cve %s: %v", rec.CVEID, err)
		}

		var p planner.ExecutionPlan
		var pErr error
		if plannerSvc.EnableLLM && plannerSvc.Refiner != nil && f.LLMTimeout > 0 {
			pCtx, cancel := context.WithTimeout(ctx, f.LLMTimeout)
			p, pErr = plannerSvc.BuildPlan(pCtx, rec)
			cancel()
		} else {
			p, pErr = plannerSvc.BuildPlan(ctx, rec)
		}
		if pErr != nil {
			if f.Logger != nil {
				f.Logger.Printf("feed_sync skip plan %s: %v", rec.CVEID, pErr)
			}
			continue
		}
		if f.Verbose && f.Logger != nil {
			var stepNames []string
			for _, st := range p.Steps {
				stepNames = append(stepNames, strings.TrimSpace(st.Tool))
			}
			f.Logger.Printf("verbose_plan cve=%s strategy=%s steps=%s",
				strings.TrimSpace(p.CVEID), strings.TrimSpace(p.Strategy), strings.Join(stepNames, "->"))
		}
		planJSON, mErr := json.Marshal(p)
		if mErr != nil {
			if f.Logger != nil {
				f.Logger.Printf("feed_sync marshal plan %s: %v", rec.CVEID, mErr)
			}
			continue
		}
		changed, err := f.Store.UpsertPlanIfChanged(ctx, p.CVEID, string(planJSON), p.Strategy)
		if err != nil {
			if f.Logger != nil {
				f.Logger.Printf("feed_sync upsert plan %s: %v", p.CVEID, err)
			}
			continue
		}
		if changed {
			if strings.TrimSpace(strings.ToLower(p.Strategy)) == "staged" && strings.TrimSpace(p.CVEID) != "" {
				stagedSeen[strings.TrimSpace(p.CVEID)] = struct{}{}
			}
		}
	}

	if f.OnStagedPlans != nil && len(stagedSeen) > 0 {
		ids := make([]string, 0, len(stagedSeen))
		for id := range stagedSeen {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		f.OnStagedPlans(ids)
	}

	done := time.Now().UTC()
	_ = f.Store.MetaSet(ctx, "last_poll_finished_at", done.Format(time.RFC3339Nano))
	_ = f.Store.MetaSet(ctx, "last_poll_records", jsonNumberStr(len(records)))
	_ = f.Store.MetaSet(ctx, "last_poll_error", "")
	return nil
}

func jsonNumberStr(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}
