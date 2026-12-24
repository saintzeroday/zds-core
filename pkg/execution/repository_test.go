package execution

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestSnapshotPreservesCanonicalRepository(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git unavailable")
	}
	dir := t.TempDir()
	run := func(args ...string) string {
		t.Helper()
		c := exec.Command(git, args...)
		c.Dir = dir
		c.Env = []string{"PATH=/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@example.invalid", "GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@example.invalid"}
		b, err := c.CombinedOutput()
		if err != nil {
			t.Fatalf("git failed: %s", b)
		}
		return strings.TrimSpace(string(b))
	}
	run("init", "-q")
	file := filepath.Join(dir, "source.txt")
	if err := os.WriteFile(file, []byte("committed"), 0600); err != nil {
		t.Fatal(err)
	}
	run("add", "source.txt")
	run("commit", "-qm", "fixture")
	commit := run("rev-parse", "HEAD")
	if err := os.WriteFile(file, []byte("unique dirty change"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "untracked.txt"), []byte("unique untracked"), 0600); err != nil {
		t.Fatal(err)
	}
	before := run("status", "--porcelain")
	files, err := SnapshotRepository(context.Background(), dir, commit, 1024)
	if err != nil {
		t.Fatal(err)
	}
	if string(files["source.txt"]) != "committed" || len(files) != 1 {
		t.Fatalf("snapshot: %v", files)
	}
	if after := run("status", "--porcelain"); after != before {
		t.Error("canonical status changed")
	}
	if data, _ := os.ReadFile(file); string(data) != "unique dirty change" {
		t.Error("canonical content changed")
	}
	if _, err = SnapshotRepository(context.Background(), dir, "HEAD", 1024); err == nil {
		t.Error("mutable revision accepted")
	}
	if _, err = SnapshotRepository(context.Background(), dir, commit, 2); err == nil {
		t.Error("unbounded repository export")
	}
	if err = os.WriteFile(filepath.Join(dir, ".gitattributes"), []byte("source.txt export-ignore export-subst\n"), 0600); err != nil {
		t.Fatal(err)
	}
	run("add", ".gitattributes")
	run("commit", "-qm", "hostile archive attributes")
	commit = run("rev-parse", "HEAD")
	files, err = SnapshotRepository(context.Background(), dir, commit, 1024)
	if err != nil || string(files["source.txt"]) != "committed" {
		t.Fatalf("attributes changed exact snapshot: %v", err)
	}
	if err = os.Symlink("/etc/passwd", filepath.Join(dir, "link")); err != nil {
		t.Skip("symlinks unavailable")
	}
	run("add", "link")
	run("commit", "-qm", "symlink")
	commit = run("rev-parse", "HEAD")
	if _, err = SnapshotRepository(context.Background(), dir, commit, 1024); err == nil {
		t.Error("symlink escaped snapshot policy")
	}
}

func TestSnapshotRejectsCredentialPathsBeforeReading(t *testing.T) {
	for _, name := range []string{".env", "service/.env.production", "credentials.json", ".aws/config", ".codex/auth.json", "certs/server.key", "id_ed25519"} {
		if !sensitiveRepositoryPath(name) {
			t.Errorf("credential path accepted: %s", name)
		}
	}
	if sensitiveRepositoryPath("src/main.go") {
		t.Error("ordinary source rejected")
	}
}
