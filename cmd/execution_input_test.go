package cmd

import (
	"os"
	"path/filepath"
	"testing"
)

func TestExecutionInputBoundsAndCompatibility(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "synthetic.json")
	data := []byte(`{"name":"synthetic"}`)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	var value map[string]string
	if err := readExecutionJSON(path, int64(len(data)), &value); err != nil || value["name"] != "synthetic" {
		t.Fatalf("valid boundary input changed: %+v %v", value, err)
	}
	if err := readExecutionJSON(path, int64(len(data)-1), &value); err == nil {
		t.Fatal("oversized input accepted")
	}
	if err := readExecutionJSON(root, 100, &value); err == nil {
		t.Fatal("directory accepted")
	}
	if err := os.WriteFile(path, append(data, []byte(` {"name":"extra"}`)...), 0600); err != nil {
		t.Fatal(err)
	}
	if err := readExecutionJSON(path, 100, &value); err == nil {
		t.Fatal("multiple documents accepted")
	}
}
