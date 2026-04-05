package executor

import "testing"

func TestParseRustscanGreppableLines(t *testing.T) {
	stdout := []byte(`
127.0.0.1 -> [80,443]
192.168.0.1 -> [22]
2001:db8::1 -> [8080, 8443]
`)
	out, err := ParseRustscanGreppableLines(stdout)
	if err != nil {
		t.Fatalf("parse error: %v", err)
	}
	// Note: IPv6 hostPort format uses brackets.
	want := map[string]struct{}{
		"127.0.0.1:80":        {},
		"127.0.0.1:443":       {},
		"192.168.0.1:22":      {},
		"[2001:db8::1]:8080":  {},
		"[2001:db8::1]:8443":  {},
	}
	if len(out) != len(want) {
		t.Fatalf("len(out)=%d want=%d out=%v", len(out), len(want), out)
	}
	for _, hp := range out {
		if _, ok := want[hp]; !ok {
			t.Fatalf("unexpected hostport %q out=%v", hp, out)
		}
	}
}

