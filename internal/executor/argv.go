package executor

import (
	"fmt"
	"os/exec"
	"strings"

	"feed-to-pwn/internal/planner"
)

// stepArgs returns augmented argv after the executable (flags and target list).
func stepArgs(step planner.PlanStep, batchListPath string, ratePPS int) ([]string, error) {
	base := append([]string(nil), step.Args...)
	tool := strings.ToLower(strings.TrimSpace(step.Tool))

	switch tool {
	case "masscan":
		base = ensureMasscanJSONStdout(base)
		if ratePPS > 0 {
			base = rewriteMasscanRate(base, ratePPS)
		}
		base = append(base, "-iL", batchListPath)
	case "httpx":
		base = append(base, "-l", batchListPath)
	case "nmap":
		base = ensureNmapXMLOutput(base)
		base = append(base, "-iL", batchListPath)
	case "nuclei":
		base = append(base, "-list", batchListPath)
	default:
		return nil, fmt.Errorf("unknown tool for argv augmentation: %s", step.Tool)
	}
	return base, nil
}

// previewArgv is argv for logging/dry-run (executable name unresolved).
func previewArgv(step planner.PlanStep, batchListPath string, ratePPS int) ([]string, error) {
	args, err := stepArgs(step, batchListPath, ratePPS)
	if err != nil {
		return nil, err
	}
	tool := strings.TrimSpace(step.Tool)
	out := make([]string, 0, 1+len(args))
	out = append(out, tool)
	out = append(out, args...)
	return out, nil
}

// buildExec prepares argv for exec: [resolvedBinary, ...augmentedArgs].
func buildExec(step planner.PlanStep, batchListPath string, ratePPS int) (bin string, argv []string, err error) {
	args, err := stepArgs(step, batchListPath, ratePPS)
	if err != nil {
		return "", nil, err
	}
	bin, err = exec.LookPath(strings.TrimSpace(step.Tool))
	if err != nil {
		return "", nil, fmt.Errorf("lookpath %q: %w", step.Tool, err)
	}
	argv = make([]string, 0, 1+len(args))
	argv = append(argv, bin)
	argv = append(argv, args...)
	return bin, argv, nil
}

// ensureNmapXMLOutput appends "-oX -" when the user has not already selected XML or -oA output.
func ensureNmapXMLOutput(args []string) []string {
	for i, a := range args {
		la := strings.ToLower(strings.TrimSpace(a))
		if la == "-ox" || strings.HasPrefix(la, "-ox=") {
			return args
		}
		if la == "-oa" || strings.HasPrefix(la, "-oa=") {
			return args
		}
		if la == "-ox" && i+1 < len(args) {
			return args
		}
	}
	out := append([]string(nil), args...)
	out = append(out, "-oX", "-")
	return out
}

func ensureMasscanJSONStdout(args []string) []string {
	for _, a := range args {
		if strings.HasPrefix(strings.ToLower(a), "-oj") {
			return args
		}
	}
	out := append([]string(nil), args...)
	out = append(out, "-oJ", "-")
	return out
}

func rewriteMasscanRate(args []string, pps int) []string {
	prefix := "--rate="
	out := make([]string, 0, len(args))
	replaced := false
	for _, a := range args {
		la := strings.ToLower(a)
		if la == "--rate" {
			replaced = true
			out = append(out, fmt.Sprintf("%s%d", prefix, pps))
			continue
		}
		if strings.HasPrefix(la, prefix) {
			replaced = true
			out = append(out, fmt.Sprintf("%s%d", prefix, pps))
			continue
		}
		out = append(out, a)
	}
	if !replaced {
		out = append(out, fmt.Sprintf("%s%d", prefix, pps))
	}
	return out
}
