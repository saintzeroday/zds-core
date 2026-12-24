//go:build !windows

package secfile

import (
	"os"
	"path/filepath"
	"testing"
)

func mode(t *testing.T, path string) os.FileMode {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

func TestWriteOwnerOnly(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	path := filepath.Join(dir, "api.key")
	if err := Write(path, []byte("secret\n")); err != nil {
		t.Fatalf("Write() error = %v", err)
	}
	if got := mode(t, path); got != 0o600 {
		t.Errorf("file mode = %o, want 600", got)
	}
	if got := mode(t, dir); got != 0o700 {
		t.Errorf("dir mode = %o, want 700", got)
	}
	data, _ := os.ReadFile(path)
	if string(data) != "secret\n" {
		t.Errorf("content = %q, want %q", data, "secret\n")
	}
}

func TestMkdirAllLeavesExistingDir(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := MkdirAll(dir); err != nil {
		t.Fatalf("MkdirAll() error = %v", err)
	}
	if got := mode(t, dir); got != 0o755 {
		t.Errorf("existing dir mode = %o, want unchanged 755", got)
	}
}

func TestReadOrCreateToken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "k", "api.key")
	first, created, err := ReadOrCreateToken(path, 32)
	if err != nil || !created {
		t.Fatalf("ReadOrCreateToken() = %q, %v, %v; want new token", first, created, err)
	}
	if len(first) != 64 {
		t.Errorf("token length = %d, want 64 hex chars", len(first))
	}
	if got := mode(t, path); got != 0o600 {
		t.Errorf("token file mode = %o, want 600", got)
	}
	second, created, err := ReadOrCreateToken(path, 32)
	if err != nil || created || second != first {
		t.Errorf("second ReadOrCreateToken() = %q, %v, %v; want existing %q", second, created, err, first)
	}
}

func TestReadOrCreateTokenRejectsEmpty(t *testing.T) {
	path := filepath.Join(t.TempDir(), "api.key")
	if err := os.WriteFile(path, []byte("\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadOrCreateToken(path, 32); err == nil {
		t.Error("ReadOrCreateToken() on empty file error = nil, want error")
	}
}

func TestRestrict(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db")
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Restrict(path); err != nil {
		t.Fatalf("Restrict() error = %v", err)
	}
	if got := mode(t, path); got != 0o600 {
		t.Errorf("mode = %o, want 600", got)
	}
}
