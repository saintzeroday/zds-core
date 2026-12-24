package cmd

import (
	"path/filepath"
	"strings"
	"testing"
)

func fakeEnv(goos string, vars map[string]string, existing ...string) pathEnv {
	have := map[string]bool{}
	for _, p := range existing {
		have[p] = true
	}
	return pathEnv{
		getenv:  func(k string) string { return vars[k] },
		cwd:     "/work",
		exeDir:  "/opt/zds",
		exists:  func(p string) bool { return have[p] },
		goos:    goos,
		homeDir: "/home/op",
	}
}

func TestResolveDBPathPrecedence(t *testing.T) {
	legacyCWD := filepath.Join("/work", dbFileName)
	legacyExe := filepath.Join("/opt/zds", dbFileName)
	xdg := filepath.Join("/home/op/.local/share/zds-core", dbFileName)

	tests := []struct {
		name            string
		flagDB, flagDir string
		env             pathEnv
		wantPath        string
		wantSource      string
		wantWarn        bool
	}{
		{"db flag beats everything", "/x/a.db", "", fakeEnv("linux", map[string]string{"ZDS_DB": "/e/b.db"}, legacyCWD), "/x/a.db", "--db flag", false},
		{"data-dir flag", "", "/srv/zds", fakeEnv("linux", nil, legacyCWD), filepath.Join("/srv/zds", dbFileName), "--data-dir flag", false},
		{"ZDS_DB", "", "", fakeEnv("linux", map[string]string{"ZDS_DB": "/e/b.db"}, legacyCWD), "/e/b.db", "ZDS_DB", false},
		{"ZDS_DATA_DIR", "", "", fakeEnv("linux", map[string]string{"ZDS_DATA_DIR": "/e"}), filepath.Join("/e", dbFileName), "ZDS_DATA_DIR", false},
		{"legacy cwd db", "", "", fakeEnv("linux", nil, legacyCWD, legacyExe), legacyCWD, "legacy working directory", true},
		{"legacy exe db", "", "", fakeEnv("linux", nil, legacyExe), legacyExe, "legacy executable directory", true},
		{"linux default", "", "", fakeEnv("linux", nil), xdg, "platform default", false},
		{"linux XDG_DATA_HOME", "", "", fakeEnv("linux", map[string]string{"XDG_DATA_HOME": "/data"}), filepath.Join("/data/zds-core", dbFileName), "platform default", false},
		{"relative XDG ignored", "", "", fakeEnv("linux", map[string]string{"XDG_DATA_HOME": "rel"}), xdg, "platform default", false},
		{"windows ProgramData", "", "", fakeEnv("windows", map[string]string{"ProgramData": `C:\ProgramData`}), filepath.Join(`C:\ProgramData`, "zds-core", dbFileName), "platform default", false},
		{"darwin", "", "", fakeEnv("darwin", nil), filepath.Join("/home/op/Library/Application Support/zds-core", dbFileName), "platform default", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path, src, warn, err := resolveDBPath(tt.flagDB, tt.flagDir, tt.env)
			if err != nil {
				t.Fatalf("resolveDBPath() error = %v", err)
			}
			if path != tt.wantPath || src != tt.wantSource {
				t.Errorf("resolveDBPath() = %q (%s), want %q (%s)", path, src, tt.wantPath, tt.wantSource)
			}
			if (warn != "") != tt.wantWarn {
				t.Errorf("warning = %q, want warning %v", warn, tt.wantWarn)
			}
			if tt.wantWarn && !strings.Contains(warn, "data migrate") {
				t.Errorf("legacy warning %q does not point to data migrate", warn)
			}
		})
	}
}

func TestResolveDBPathConflicts(t *testing.T) {
	if _, _, _, err := resolveDBPath("/a.db", "/dir", fakeEnv("linux", nil)); err == nil {
		t.Error("--db with --data-dir error = nil, want conflict")
	}
	env := fakeEnv("linux", map[string]string{"ZDS_DB": "/a.db", "ZDS_DATA_DIR": "/d"})
	if _, _, _, err := resolveDBPath("", "", env); err == nil {
		t.Error("ZDS_DB with ZDS_DATA_DIR error = nil, want conflict")
	}
}
