package server

import "testing"

func TestWebDirAllowed(t *testing.T) {
	cases := []struct {
		name string
		dir  string
		want bool
	}{
		{name: "default web dir", dir: "web", want: true},
		{name: "dot relative web dir", dir: "./web", want: true},
		{name: "empty disabled", dir: "", want: false},
		{name: "filesystem root disabled", dir: "/", want: false},
		{name: "tmp root disabled", dir: "/tmp", want: false},
		{name: "users root disabled", dir: "/Users", want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, _ := WebDirAllowed(tc.dir)
			if got != tc.want {
				t.Fatalf("WebDirAllowed(%q): want %t, got %t", tc.dir, tc.want, got)
			}
		})
	}
}
