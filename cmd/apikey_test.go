package cmd

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func withDBPath(t *testing.T, path string) {
	t.Helper()
	old := dbPath
	dbPath = path
	t.Cleanup(func() { dbPath = old })
}

func TestValidateAPIKey(t *testing.T) {
	tests := []struct {
		key     string
		wantErr bool
	}{
		{"CHANGE_ME", true},
		{"changeme", true},
		{"[APIKEY]", true},
		{"short", true},
		{"0123456789abcde", true},
		{"0123456789abcdef", false},
		{strings.Repeat("a", 64), false},
	}
	for _, tt := range tests {
		if err := validateAPIKey(tt.key); (err != nil) != tt.wantErr {
			t.Errorf("validateAPIKey(%q) error = %v, wantErr %v", tt.key, err, tt.wantErr)
		}
	}
}

func TestResolveAPIKeyPrecedence(t *testing.T) {
	dir := t.TempDir()
	withDBPath(t, filepath.Join(dir, "zds-core.db"))
	t.Setenv("ZDS_API_KEY", "env-key-0123456789")

	key, src, _, err := resolveAPIKey("flag-key-0123456789")
	if err != nil || key != "flag-key-0123456789" || src != "--api-key flag" {
		t.Errorf("resolveAPIKey(flag) = %q, %q, %v; want flag key", key, src, err)
	}
	key, src, _, err = resolveAPIKey("")
	if err != nil || key != "env-key-0123456789" || src != "ZDS_API_KEY" {
		t.Errorf("resolveAPIKey(env) = %q, %q, %v; want env key", key, src, err)
	}
	if _, err := os.Stat(filepath.Join(dir, apiKeyFileName)); !os.IsNotExist(err) {
		t.Error("flag/env resolution wrote a key file, want none")
	}
}

func TestResolveAPIKeyGeneratesAndReuses(t *testing.T) {
	dir := t.TempDir()
	withDBPath(t, filepath.Join(dir, "zds-core.db"))
	t.Setenv("ZDS_API_KEY", "")

	first, src, created, err := resolveAPIKey("")
	if err != nil || !created || len(first) != 64 {
		t.Fatalf("resolveAPIKey() = %q, %v, %v; want new 64-char key", first, created, err)
	}
	if strings.Contains(src, first) {
		t.Error("source description contains the key value")
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(filepath.Join(dir, apiKeyFileName))
		if err != nil {
			t.Fatal(err)
		}
		if got := fi.Mode().Perm(); got != 0o600 {
			t.Errorf("api.key mode = %o, want 600", got)
		}
	}
	second, _, created, err := resolveAPIKey("")
	if err != nil || created || second != first {
		t.Errorf("second resolveAPIKey() = %q, created=%v, %v; want reuse of %q", second, created, err, first)
	}
}

func TestResolveAPIKeyRejectsPlaceholder(t *testing.T) {
	withDBPath(t, filepath.Join(t.TempDir(), "zds-core.db"))
	t.Setenv("ZDS_API_KEY", "CHANGE_ME")
	if _, _, _, err := resolveAPIKey(""); err == nil {
		t.Error("resolveAPIKey() with ZDS_API_KEY=CHANGE_ME error = nil, want rejection")
	}
	if _, _, _, err := resolveAPIKey("CHANGE_ME"); err == nil {
		t.Error("resolveAPIKey(\"CHANGE_ME\") error = nil, want rejection")
	}
}
