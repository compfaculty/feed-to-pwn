package executor

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestReadTargetsFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "t.txt")
	content := "10.0.0.1\n\n# c\n192.0.2.0/24\n"
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ReadTargetsFile(p)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"10.0.0.1", "192.0.2.0/24"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}
}
