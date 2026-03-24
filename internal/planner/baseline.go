package planner

import (
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"

	"feed-to-pwn/internal/intel"
)

func BuildBaselinePlan(in intel.ReconInput) ExecutionPlan {
	if !isNetworkReconApplicable(in) {
		return ExecutionPlan{
			CVEID:    in.CVEID,
			Strategy: "non_network",
			Reason:   "No reliable network-service attack surface detected; skipping port/service recon plan.",
			Steps:    []PlanStep{},
			RiskControls: RiskControls{
				AllowedTools:    []string{"masscan", "httpx", "nmap", "nuclei"},
				DeniedFlags:     defaultDeniedFlags,
				RequireArgvMode: true,
			},
		}
	}

	ports := normalizedPorts(in.Ports)
	portSpec := joinPorts(ports)
	proto := primaryProtocol(in.Protocols)

	steps := []PlanStep{
		{
			Tool:    "masscan",
			Args:    []string{"-p" + portSpec, "--rate=100000", "--open-only"},
			Purpose: "Fast discovery on CVE-targeted ports",
			Filter: StepFilter{
				PortRequired: true,
				Protocol:     proto,
			},
		},
	}

	if hasHTTPProtocol(in.Protocols) {
		steps = append(steps, PlanStep{
			Tool:    "httpx",
			Args:    []string{"-title", "-server", "-tech-detect", "-silent", "-json"},
			Purpose: "HTTP service fingerprint and technology detection",
			Filter: StepFilter{
				PortRequired:   true,
				Protocol:       "http",
				RequiresBanner: true,
			},
		})
	} else {
		steps = append(steps, PlanStep{
			Tool:    "nmap",
			Args:    []string{"-sV", "-Pn", "-p", portSpec, "--version-light"},
			Purpose: "Service/version fingerprint for non-HTTP targets",
			Filter: StepFilter{
				PortRequired:   true,
				Protocol:       proto,
				RequiresBanner: true,
			},
		})
	}

	steps = append(steps, PlanStep{
		Tool: "nuclei",
		Args: []string{
			"-silent",
			"-json",
			"-t", templateHint(in.CVEID),
		},
		Purpose: "Vulnerability validation against candidate hosts",
		Filter: StepFilter{
			PortRequired: true,
			Protocol:     proto,
		},
	})

	fallbacks := []PlanStep{
		{
			Tool:    "nmap",
			Args:    []string{"-sV", "-Pn", "-p", portSpec, "--reason"},
			Purpose: "Fallback service validation when primary fingerprint is inconclusive",
			Filter: StepFilter{
				PortRequired:   true,
				Protocol:       proto,
				RequiresBanner: true,
			},
		},
	}

	return ExecutionPlan{
		CVEID:    in.CVEID,
		Strategy: "staged",
		Steps:    steps,
		Fallbacks: fallbacks,
		RiskControls: RiskControls{
			MaxRatePPS:      100000,
			MaxConcurrency:  0,
			AllowedTools:    []string{"masscan", "httpx", "nmap", "nuclei"},
			DeniedFlags:     defaultDeniedFlags,
			RequireArgvMode: true,
		},
	}
}

func isNetworkReconApplicable(in intel.ReconInput) bool {
	text := strings.ToLower(strings.TrimSpace(in.Title + " " + in.Description))
	if in.AttackVector != "" && strings.ToLower(strings.TrimSpace(in.AttackVector)) != "remote" {
		return false
	}

	serviceHints := []string{
		"server", "daemon", "service", "router", "gateway", "vpn", "web interface",
		"http", "https", "ssh", "smtp", "dns", "ntp", "rdp", "api endpoint",
	}
	libraryHints := []string{
		"library", "component", "module", "bundled", "source file", "program files",
		"out-of-bounds", "heap buffer", "integer overflow", "deserialization",
	}
	ciCdHints := []string{
		"github actions", "workflow", "workflows", "ci/cd", "pipeline",
		"pull request", "pr title", "branch name", "github_token", "supply chain",
		".github/workflows", "repository", "repo",
	}

	hasServiceHint := containsAny(text, serviceHints)
	hasLibraryHint := containsAny(text, libraryHints)
	hasCiCdHint := containsAny(text, ciCdHints)
	hasUsefulPorts := len(normalizedPortsNoDefault(in.Ports)) > 0
	hasKnownProtocol := hasHTTPProtocol(in.Protocols) || containsAny(strings.Join(in.Protocols, " "), []string{
		"ssh", "smtp", "dns", "ntp", "rdp", "ftp", "ldap", "smb", "mysql", "postgres",
	})
	if hasCiCdHint {
		return false
	}
	if hasLibraryHint && looksLikeDefaultWebFallback(in, text) {
		return false
	}

	if hasLibraryHint && !hasServiceHint && !hasKnownProtocol {
		return false
	}
	if hasKnownProtocol && (hasUsefulPorts || hasServiceHint) {
		return true
	}
	if hasServiceHint && hasUsefulPorts {
		return true
	}
	return false
}

func looksLikeDefaultWebFallback(in intel.ReconInput, text string) bool {
	if containsAny(text, []string{"http", "https", "web", "api", "server", "daemon", "gateway", "router"}) {
		return false
	}
	p := normalizedPortsNoDefault(in.Ports)
	if len(p) != 2 || p[0] != 80 || p[1] != 443 {
		return false
	}
	if len(in.Protocols) != 1 {
		return false
	}
	proto := strings.ToLower(strings.TrimSpace(in.Protocols[0]))
	return proto == "http" || proto == "tcp"
}

func containsAny(hay string, needles []string) bool {
	for _, n := range needles {
		if strings.Contains(hay, n) {
			return true
		}
	}
	return false
}

func normalizedPorts(ports []int) []int {
	out := normalizedPortsNoDefault(ports)
	if len(out) == 0 {
		return []int{80, 443}
	}
	return out
}

func normalizedPortsNoDefault(ports []int) []int {
	if len(ports) == 0 {
		return nil
	}
	uniq := map[int]struct{}{}
	for _, p := range ports {
		if p > 0 && p < 65536 {
			uniq[p] = struct{}{}
		}
	}
	out := make([]int, 0, len(uniq))
	for p := range uniq {
		out = append(out, p)
	}
	sort.Ints(out)
	return out
}

func joinPorts(ports []int) string {
	parts := make([]string, 0, len(ports))
	for _, p := range ports {
		parts = append(parts, strconv.Itoa(p))
	}
	return strings.Join(parts, ",")
}

func hasHTTPProtocol(protocols []string) bool {
	for _, p := range protocols {
		l := strings.ToLower(strings.TrimSpace(p))
		if l == "http" || l == "https" {
			return true
		}
	}
	return false
}

func primaryProtocol(protocols []string) string {
	if hasHTTPProtocol(protocols) {
		return "http"
	}
	if len(protocols) == 0 {
		return "tcp"
	}
	normalized := make([]string, 0, len(protocols))
	for _, p := range protocols {
		normalized = append(normalized, strings.ToLower(strings.TrimSpace(p)))
	}
	slices.Sort(normalized)
	return normalized[0]
}

func templateHint(cveID string) string {
	if strings.TrimSpace(cveID) == "" {
		return "cves"
	}
	parts := strings.Split(strings.ToUpper(strings.TrimSpace(cveID)), "-")
	if len(parts) < 2 {
		return "cves"
	}
	return fmt.Sprintf("cves/%s/%s.yaml", parts[1], strings.ToUpper(cveID))
}

