package planner

import (
	"fmt"
	"strings"
)

var (
	defaultAllowedTools = map[string]struct{}{
		"masscan": {},
		"httpx":   {},
		"nmap":    {},
		"nuclei":  {},
	}
	defaultDeniedFlags = []string{
		"--top-ports",
		"-p-",
		"-p1-65535",
	}
)

func ValidatePlan(plan ExecutionPlan) error {
	if strings.TrimSpace(plan.CVEID) == "" {
		return fmt.Errorf("missing cve_id")
	}
	if plan.Strategy != "staged" && plan.Strategy != "non_network" {
		return fmt.Errorf("unsupported strategy: %s", plan.Strategy)
	}
	if plan.Strategy == "staged" && len(plan.Steps) == 0 {
		return fmt.Errorf("plan must include steps")
	}
	if plan.Strategy == "non_network" && len(plan.Steps) != 0 {
		return fmt.Errorf("non_network strategy must not include scan steps")
	}

	for i, step := range append([]PlanStep{}, append(plan.Steps, plan.Fallbacks...)...) {
		tool := strings.TrimSpace(step.Tool)
		if _, ok := defaultAllowedTools[tool]; !ok {
			return fmt.Errorf("step %d uses disallowed tool: %s", i, tool)
		}
		for _, arg := range step.Args {
			for _, denied := range defaultDeniedFlags {
				if strings.Contains(strings.ToLower(arg), strings.ToLower(denied)) {
					return fmt.Errorf("step %d contains denied flag %s", i, denied)
				}
			}
		}
	}
	return nil
}

