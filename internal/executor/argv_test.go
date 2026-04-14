package executor

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"feed-to-pwn/internal/planner"
)

func TestEnsureNmapXMLOutput(t *testing.T) {
	args := []string{"-sV", "-Pn", "-p80"}
	got := ensureNmapXMLOutput(args)
	if len(got) != len(args)+2 || got[len(got)-2] != "-oX" || got[len(got)-1] != "-" {
		t.Fatalf("expected -oX - appended: %v", got)
	}
	if got := ensureNmapXMLOutput([]string{"-oX", "-"}); len(got) != 2 {
		t.Fatalf("passthrough -oX -: %v", got)
	}
	if got := ensureNmapXMLOutput([]string{"-oX", "/tmp/x.xml"}); len(got) != 2 {
		t.Fatalf("passthrough -oX path: %v", got)
	}
}

func TestMaybeEnableNmapVulscan(t *testing.T) {
	base := []string{"-sV", "-Pn"}
	got := maybeEnableNmapVulscan(base)
	if len(got) != len(base) {
		t.Fatalf("should be unchanged when disabled: %v", got)
	}

	t.Setenv("ENABLE_VULSCAN", "1")
	got = maybeEnableNmapVulscan(base)
	joined := ""
	for _, a := range got {
		joined += a + " "
	}
	if !strings.Contains(joined, "vulscan/vulscan.nse") {
		t.Fatalf("missing vulscan script: %v", got)
	}

	got2 := maybeEnableNmapVulscan([]string{"--script", "default,safe"})
	if len(got2) < 2 || !strings.Contains(got2[1], "vulscan/vulscan.nse") {
		t.Fatalf("failed merge --script value: %v", got2)
	}

	got3 := maybeEnableNmapVulscan([]string{"--script=vulscan/vulscan.nse"})
	if len(got3) != 1 {
		t.Fatalf("should avoid duplicate vulscan: %v", got3)
	}
}

func TestEnsureMasscanJSONStdout(t *testing.T) {
	args := []string{"-p80", "--rate=1000"}
	got := ensureMasscanJSONStdout(args)
	if len(got) != len(args)+2 {
		t.Fatalf("expected 2 extra args, got %v", got)
	}
	if got[len(got)-2] != "-oJ" || got[len(got)-1] != "-" {
		t.Fatalf("-oJ - not appended: %v", got)
	}
	args2 := []string{"-oJ", "-"}
	if ensureMasscanJSONStdout(args2) == nil {
		t.Fatal("nil slice")
	}
}

func TestRewriteMasscanRate(t *testing.T) {
	args := []string{"-p80", "--rate=999", "--open-only"}
	got := rewriteMasscanRate(args, 500)
	found := false
	for _, a := range got {
		if a == "--rate=500" {
			found = true
		}
		if a == "--rate=999" {
			t.Fatal("old rate retained")
		}
	}
	if !found {
		t.Fatalf("rate not rewritten: %v", got)
	}
	got2 := rewriteMasscanRate([]string{"-p80"}, 123)
	if got2[len(got2)-1] != "--rate=123" {
		t.Fatalf("rate not inserted: %v", got2)
	}
}

func TestBuildExecAugmentsTargets(t *testing.T) {
	if _, err := exec.LookPath("masscan"); err != nil {
		t.Skip("masscan not on PATH")
	}
	tmp := t.TempDir()
	list := filepath.Join(tmp, "t.txt")
	step := planner.PlanStep{Tool: "masscan", Args: []string{"-p443", "--open-only"}}
	_, argv, err := buildExec(step, list, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if len(argv) < 4 {
		t.Fatalf("argv too short: %v", argv)
	}
	if argv[len(argv)-2] != "-iL" || argv[len(argv)-1] != list {
		t.Fatalf("-iL not last pair: %v", argv)
	}
	if filepath.Base(argv[0]) != "masscan" {
		t.Fatalf("resolved binary: %s", argv[0])
	}
}

func TestBuildExecHttpxNmapNuclei(t *testing.T) {
	tmp := t.TempDir()
	p := filepath.Join(tmp, "x.txt")
	for _, tc := range []struct {
		tool string
		want string
	}{
		{"httpx", "-l"},
		{"nmap", "-iL"},
		{"nuclei", "-list"},
	} {
		step := planner.PlanStep{Tool: tc.tool, Args: []string{"-silent"}}
		_, argv, err := buildExec(step, p, 0)
		if err != nil {
			t.Skip(err)
		}
		if len(argv) < 3 {
			t.Fatalf("%s argv: %v", tc.tool, argv)
		}
		if argv[len(argv)-2] != tc.want {
			t.Fatalf("%s want flag %s got %v", tc.tool, tc.want, argv)
		}
		if argv[len(argv)-1] != p {
			t.Fatalf("%s wrong path", tc.tool)
		}
	}
}
