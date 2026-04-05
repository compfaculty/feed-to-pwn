package executor

import (
	"fmt"
	"strings"

	"feed-to-pwn/internal/planner"
)

func effectiveRatePPS(cli int, plan int) int {
	var vals []int
	if cli > 0 {
		vals = append(vals, cli)
	}
	if plan > 0 {
		vals = append(vals, plan)
	}
	if len(vals) == 0 {
		return 0
	}
	min := vals[0]
	for _, v := range vals[1:] {
		if v < min {
			min = v
		}
	}
	return min
}

func effectiveConcurrency(cli int, planMax int) int {
	c := cli
	if c <= 0 {
		c = 4
	}
	if planMax > 0 && c > planMax {
		return planMax
	}
	return c
}

func checkAllowedTool(tool string, allowed []string) error {
	if len(allowed) == 0 {
		return nil
	}
	t := strings.ToLower(strings.TrimSpace(tool))
	for _, a := range allowed {
		if strings.ToLower(strings.TrimSpace(a)) == t {
			return nil
		}
	}
	return fmt.Errorf("tool %q not in allowed_tools", tool)
}

func checkDeniedFlags(args []string, denied []string) error {
	if len(denied) == 0 {
		return nil
	}
	for i, arg := range args {
		la := strings.ToLower(arg)
		for _, d := range denied {
			d = strings.ToLower(strings.TrimSpace(d))
			if d == "" {
				continue
			}
			if strings.Contains(la, d) {
				return fmt.Errorf("step arg %d contains denied flag %q", i, d)
			}
		}
	}
	return nil
}

func validateStepAgainstRisk(step planner.PlanStep, rc planner.RiskControls) error {
	if err := checkAllowedTool(step.Tool, rc.AllowedTools); err != nil {
		return err
	}
	if err := checkDeniedFlags(step.Args, rc.DeniedFlags); err != nil {
		return err
	}
	if rc.RequireArgvMode {
		for i, arg := range step.Args {
			if strings.ContainsAny(arg, "|&\\;\n\r$`") {
				return fmt.Errorf("step arg %d contains shell metacharacters (require_argv_mode)", i)
			}
		}
	}
	return nil
}
