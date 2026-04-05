package executor

import (
	"strconv"
	"strings"

	"feed-to-pwn/internal/planner"
)

// MasscanPortsFromPlan returns port ints from the first masscan step in the plan.
func MasscanPortsFromPlan(p planner.ExecutionPlan) []int {
	for _, st := range p.Steps {
		if strings.ToLower(strings.TrimSpace(st.Tool)) == "masscan" {
			return parseMasscanArgsPorts(st.Args)
		}
	}
	return nil
}

func parseMasscanArgsPorts(args []string) []int {
	var ports []int
	for i := 0; i < len(args); i++ {
		a := args[i]
		la := strings.ToLower(a)
		if strings.HasPrefix(la, "-p") && la != "-pn" {
			spec := a[2:]
			if spec == "" && i+1 < len(args) {
				i++
				spec = args[i]
			}
			for _, seg := range strings.Split(spec, ",") {
				seg = strings.TrimSpace(seg)
				if seg == "" {
					continue
				}
				if strings.Contains(seg, "-") {
					parts := strings.SplitN(seg, "-", 2)
					seg = strings.TrimSpace(parts[0])
				}
				n, err := strconv.Atoi(seg)
				if err == nil && n > 0 && n < 65536 {
					ports = append(ports, n)
				}
			}
		}
	}
	return uniqIntsSorted(ports)
}

func uniqIntsSorted(in []int) []int {
	seen := make(map[int]struct{})
	var out []int
	for _, n := range in {
		if _, ok := seen[n]; ok {
			continue
		}
		seen[n] = struct{}{}
		out = append(out, n)
	}
	for i := 0; i < len(out); i++ {
		for j := i + 1; j < len(out); j++ {
			if out[j] < out[i] {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}
