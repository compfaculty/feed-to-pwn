package executor

import (
	"testing"

	"feed-to-pwn/internal/planner"
)

func TestEffectiveRatePPS(t *testing.T) {
	if effectiveRatePPS(1000, 500) != 500 {
		t.Fatal()
	}
	if effectiveRatePPS(0, 200) != 200 {
		t.Fatal()
	}
	if effectiveRatePPS(300, 0) != 300 {
		t.Fatal()
	}
	if effectiveRatePPS(0, 0) != 0 {
		t.Fatal()
	}
}

func TestEffectiveConcurrency(t *testing.T) {
	if effectiveConcurrency(8, 3) != 3 {
		t.Fatal()
	}
	if effectiveConcurrency(4, 0) != 4 {
		t.Fatal()
	}
}

func TestValidateStepAgainstRisk(t *testing.T) {
	rc := planner.RiskControls{
		AllowedTools:    []string{"masscan"},
		DeniedFlags:     []string{"-p-"},
		RequireArgvMode: true,
	}
	err := validateStepAgainstRisk(planner.PlanStep{Tool: "masscan", Args: []string{"-p80"}}, rc)
	if err != nil {
		t.Fatal(err)
	}
	if validateStepAgainstRisk(planner.PlanStep{Tool: "nmap", Args: []string{}}, rc) == nil {
		t.Fatal("expected deny nmap")
	}
	if validateStepAgainstRisk(planner.PlanStep{Tool: "masscan", Args: []string{"--", "-p-"}}, rc) == nil {
		t.Fatal("expected denied flag")
	}
}
