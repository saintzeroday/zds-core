package main

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"
)

func TestResolveAgentAPIKeyPrecedence(t *testing.T) {
	file := filepath.Join(t.TempDir(), "agent-api.key")
	if err := os.WriteFile(file, []byte("file-key-0123456789\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ZDS_API_KEY", "env-key-0123456789")

	tests := []struct {
		name, flag, wantKey, wantSrc string
		clearEnv                     bool
	}{
		{"flag wins", "flag-key-0123456789", "flag-key-0123456789", "-api-key flag", false},
		{"env next", "", "env-key-0123456789", "ZDS_API_KEY", false},
		{"file last", "", "file-key-0123456789", "key file " + file, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.clearEnv {
				t.Setenv("ZDS_API_KEY", "")
			}
			key, src, err := resolveAgentAPIKey(tt.flag, file)
			if err != nil || key != tt.wantKey || src != tt.wantSrc {
				t.Errorf("resolveAgentAPIKey() = %q, %q, %v; want %q, %q", key, src, err, tt.wantKey, tt.wantSrc)
			}
		})
	}
}

func TestResolveAgentAPIKeyMissing(t *testing.T) {
	t.Setenv("ZDS_API_KEY", "")
	if runtime.GOOS == "windows" {
		t.Skip("registry fallback may be populated on a Windows host")
	}
	if _, _, err := resolveAgentAPIKey("", filepath.Join(t.TempDir(), "none")); err == nil {
		t.Error("resolveAgentAPIKey() with no source error = nil, want error")
	}
}

func TestSplitAgentServiceArgs(t *testing.T) {
	clean, key := splitAgentServiceArgs([]string{"-install", "-server", "https://z:8443", "-api-key", "k-0123456789abcdef", "-server-pin", "ab"})
	want := []string{"-server", "https://z:8443", "-server-pin", "ab"}
	if !reflect.DeepEqual(clean, want) || key != "k-0123456789abcdef" {
		t.Errorf("splitAgentServiceArgs() = %v, %q; want %v, key", clean, key, want)
	}
}

func TestIsPlaceholder(t *testing.T) {
	for _, v := range []string{"", "CHANGE_ME", "changeme", "[APIKEY]"} {
		if !isPlaceholder(v) {
			t.Errorf("isPlaceholder(%q) = false, want true", v)
		}
	}
	if isPlaceholder("https://10.0.0.5:8443") {
		t.Error("isPlaceholder(real URL) = true, want false")
	}
}

func TestSaveStateOwnerOnly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX modes; Windows uses ACLs")
	}
	path := filepath.Join(t.TempDir(), "zds", "agent-state.json")
	if err := saveState(path, &AgentState{AgentID: "a1", Token: "t"}); err != nil {
		t.Fatalf("saveState() error = %v", err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := fi.Mode().Perm(); got != 0o600 {
		t.Errorf("state file mode = %o, want 600", got)
	}
	st, err := loadState(path)
	if err != nil || st.AgentID != "a1" {
		t.Errorf("loadState() = %+v, %v; want agent a1", st, err)
	}
}
