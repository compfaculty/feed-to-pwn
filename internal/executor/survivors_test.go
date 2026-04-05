package executor

import (
	"reflect"
	"strings"
	"testing"
)

func TestParseMasscanJSONLines(t *testing.T) {
	raw := `{"ip":"198.51.100.2","ports":[{"proto":"tcp","port":80}]}
{"ip":"2001:db8::1","ports":[{"proto":"tcp","port":443}]}
`
	got, err := ParseMasscanJSONLines([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"198.51.100.2:80", "[2001:db8::1]:443"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestParseHttpxJSONLines(t *testing.T) {
	raw := `
{"url":"https://example.com/path","status-code":200}
garbage line
{"url":"http://192.0.2.1:8080/"}`
	got, err := ParseHttpxJSONLines([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("got %v", got)
	}
	seen := strings.Join(got, " ")
	if !strings.Contains(seen, "example.com") || !strings.Contains(seen, "192.0.2.1:8080") {
		t.Fatalf("got %v", got)
	}
}

func TestNucleiTargetsFromHostPorts(t *testing.T) {
	in := []string{"192.0.2.1:443", "192.0.2.2:80", "192.0.2.3:9000", "https://x.test/a"}
	got := NucleiTargetsFromHostPorts(in)
	want := map[string]bool{
		"https://192.0.2.1": true,
		"http://192.0.2.2":   true,
		"http://192.0.2.3:9000": true,
		"https://x.test/a": true,
	}
	if len(got) != len(want) {
		t.Fatalf("len got %d want %d: %v", len(got), len(want), got)
	}
	for _, s := range got {
		if !want[s] {
			t.Fatalf("unexpected %q in %v", s, got)
		}
	}
}
