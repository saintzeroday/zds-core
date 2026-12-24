package scanner

import (
	"runtime"
	"strings"
	"testing"
)

func TestRequireToolMissing(t *testing.T) {
	err := requireTool("definitely-not-a-real-binary-xyz", "install hint here")
	if err == nil {
		t.Fatal("requireTool(missing) = nil, want error")
	}
	if !strings.Contains(err.Error(), "install hint here") {
		t.Errorf("requireTool error = %q, want it to include the install hint", err)
	}
}

func TestRequireToolPresent(t *testing.T) {
	// "go" is guaranteed present in the test environment; on Windows it's go.exe,
	// which LookPath resolves via PATHEXT.
	tool := "go"
	if runtime.GOOS == "windows" {
		tool = "cmd" // always on PATH on Windows
	}
	if err := requireTool(tool, "hint"); err != nil {
		t.Errorf("requireTool(%q) = %v, want nil (tool should be on PATH)", tool, err)
	}
}

func TestArtifactsDirDefault(t *testing.T) {
	// The default is a working-directory-relative "runs"; the CLI overrides it to
	// an absolute path under the data dir at startup. Guard against an accidental
	// empty default, which would write artifacts to the filesystem root.
	if ArtifactsDir == "" {
		t.Error("ArtifactsDir default is empty")
	}
}
