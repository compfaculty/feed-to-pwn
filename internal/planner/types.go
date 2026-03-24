package planner

type RiskControls struct {
	MaxRatePPS      int      `json:"max_rate_pps,omitempty"`
	MaxConcurrency  int      `json:"max_concurrency,omitempty"`
	AllowedTools    []string `json:"allowed_tools,omitempty"`
	DeniedFlags     []string `json:"denied_flags,omitempty"`
	RequireArgvMode bool     `json:"require_argv_mode"`
}

type StepFilter struct {
	PortRequired   bool   `json:"port_required"`
	Protocol       string `json:"protocol,omitempty"`
	RequiresBanner bool   `json:"requires_banner,omitempty"`
}

type PlanStep struct {
	Tool    string     `json:"tool"`
	Args    []string   `json:"args"`
	Purpose string     `json:"purpose"`
	Filter  StepFilter `json:"filter"`
	Notes   string     `json:"notes,omitempty"`
}

type ExecutionPlan struct {
	CVEID        string       `json:"cve_id"`
	Strategy     string       `json:"strategy"`
	Reason       string       `json:"reason,omitempty"`
	Steps        []PlanStep   `json:"steps"`
	Fallbacks    []PlanStep   `json:"fallbacks,omitempty"`
	RiskControls RiskControls `json:"risk_controls"`
}

