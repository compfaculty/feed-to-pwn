package planner

import (
	"context"
	"log"

	"feed-to-pwn/internal/intel"
)

type Service struct {
	EnableLLM bool
	Refiner   *OpenAIRefiner
	Logger    *log.Logger
}

func (s *Service) BuildPlan(ctx context.Context, in intel.ReconInput) (ExecutionPlan, error) {
	base := BuildBaselinePlan(in)
	if err := ValidatePlan(base); err != nil {
		return ExecutionPlan{}, err
	}
	if !s.EnableLLM || s.Refiner == nil {
		if s.Logger != nil {
			s.Logger.Printf("cve=%s planner_mode=baseline_only", in.CVEID)
		}
		return base, nil
	}
	if base.Strategy == "non_network" {
		if s.Logger != nil {
			s.Logger.Printf("cve=%s planner_mode=non_network_skip_llm reason=%q", in.CVEID, base.Reason)
		}
		return base, nil
	}
	if s.Logger != nil {
		s.Logger.Printf("cve=%s planner_mode=llm_refine_start", in.CVEID)
	}
	refined, err := s.Refiner.RefinePlan(ctx, in, base)
	if err != nil {
		// Keep planner deterministic on refinement failures.
		if s.Logger != nil {
			s.Logger.Printf("cve=%s planner_mode=llm_refine_fallback err=%v", in.CVEID, err)
		}
		return base, nil
	}
	if s.Logger != nil {
		s.Logger.Printf("cve=%s planner_mode=llm_refine_success", in.CVEID)
	}
	return refined, nil
}

