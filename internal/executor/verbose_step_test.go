package executor

import (
	"reflect"
	"testing"
)

func TestPortsByIPFromHostPorts(t *testing.T) {
	input := []string{
		"10.0.0.1:80",
		"10.0.0.1:443",
		"10.0.0.1:443",
		"192.168.1.2:22",
	}
	got := portsByIPFromHostPorts(input)
	want := map[string][]int{
		"10.0.0.1":    {80, 443},
		"192.168.1.2": {22},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v want %#v", got, want)
	}
}
