package execution

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var commitID = regexp.MustCompile(`^(?:[a-f0-9]{40}|[a-f0-9]{64})$`)

// SnapshotRepository exports a full exact commit as bounded file bytes. Only
// trusted CLI/resolver wiring may supply the host directory. Worker TaskSpec
// repository metadata never invokes this helper. No checkout, worktree, shared
// Git directory, filter process, hook, hardlink or canonical write is involved.
// Symlinks, submodules and secret-shaped content are rejected for this slice.
func SnapshotRepository(ctx context.Context, directory, commit string, maxBytes int) (map[string][]byte, error) {
	if !filepath.IsAbs(directory) || !commitID.MatchString(commit) || maxBytes < 1 || maxBytes > 8<<20 {
		return nil, fmt.Errorf("absolute repository and full commit hash with bounded export required")
	}
	binary, err := exec.LookPath("git")
	if err != nil {
		return nil, err
	}
	r := processRunner{binary: binary}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	run := func(args []string, input []byte, limit int) (CommandResult, error) {
		args = append([]string{"--no-optional-locks", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null"}, args...)
		return r.Run(ctx, process{Args: args, Env: []string{"PATH=/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_TERMINAL_PROMPT=0", "GIT_NO_REPLACE_OBJECTS=1"}, Dir: directory, Input: input, Limit: limit})
	}
	out, err := run([]string{"cat-file", "-t", commit}, nil, 1024)
	if err != nil {
		return nil, err
	}
	if out.ExitCode != 0 || strings.TrimSpace(out.Stdout) != "commit" {
		return nil, fmt.Errorf("revision must identify an existing commit")
	}
	// Read blobs directly: git archive honors export-ignore/export-subst and
	// could silently omit or alter committed files in a hostile repository.
	out, err = run([]string{"ls-tree", "--full-tree", "-r", "-z", commit}, nil, 1<<20)
	if err != nil {
		return nil, err
	}
	if out.ExitCode != 0 {
		return nil, fmt.Errorf("cannot inspect repository tree")
	}
	type entry struct{ name, oid string }
	var entries []entry
	var batch strings.Builder
	for _, item := range strings.Split(out.Stdout, "\x00") {
		if item == "" {
			continue
		}
		header, name, ok := strings.Cut(item, "\t")
		fields := strings.Fields(header)
		if !ok || len(fields) != 3 || fields[1] != "blob" || (fields[0] != "100644" && fields[0] != "100755") || !validPath(name) || name == ".git" || strings.HasPrefix(name, ".git/") || sensitiveRepositoryPath(name) || len(entries) >= 2048 {
			return nil, fmt.Errorf("repository entry outside snapshot policy")
		}
		entries = append(entries, entry{name, fields[2]})
		batch.WriteString(fields[2] + "\n")
	}
	out, err = run([]string{"cat-file", "--batch"}, []byte(batch.String()), maxBytes+(2<<20))
	if err != nil {
		return nil, err
	}
	if out.ExitCode != 0 {
		return nil, fmt.Errorf("repository blob export failed")
	}
	reader := bufio.NewReader(bytes.NewReader([]byte(out.Stdout)))
	files := map[string][]byte{}
	total := 0
	for _, e := range entries {
		header, err := reader.ReadString('\n')
		if err != nil {
			return nil, err
		}
		fields := strings.Fields(header)
		if len(fields) != 3 || fields[0] != e.oid || fields[1] != "blob" {
			return nil, fmt.Errorf("invalid repository blob response")
		}
		size, err := strconv.Atoi(fields[2])
		if err != nil || size < 0 || size > maxBytes-total {
			return nil, fmt.Errorf("repository snapshot exceeds budget")
		}
		data := make([]byte, size)
		if _, err = io.ReadFull(reader, data); err != nil {
			return nil, err
		}
		if sep, err := reader.ReadByte(); err != nil || sep != '\n' {
			return nil, fmt.Errorf("invalid repository blob separator")
		}
		if safeText(string(data)) != string(data) {
			return nil, fmt.Errorf("repository snapshot contains possible credentials")
		}
		files[e.name] = data
		total += size
	}
	return files, nil
}

// Reject likely credential files by name before reading their blob contents.
func sensitiveRepositoryPath(name string) bool {
	base := strings.ToLower(path.Base(name))
	if base == ".env" || strings.HasPrefix(base, ".env.") || base == "auth.json" || base == "credentials.json" || base == "id_rsa" || base == "id_ed25519" || strings.HasSuffix(base, ".key") {
		return true
	}
	for _, part := range strings.Split(name, "/") {
		if part == ".ssh" || part == ".aws" || part == ".codex" || part == ".claude" {
			return true
		}
	}
	return false
}

// ValidateSourceFile applies the same credential screening to direct source
// maps as repository snapshots. It is defense in depth, not a secret detector
// for arbitrary encodings. Callers must still supply explicitly selected data.
func ValidateSourceFile(name, content string) error {
	if !validPath(name) || sensitiveRepositoryPath(name) || safeText(content) != content {
		return fmt.Errorf("source file outside secret-free policy")
	}
	return nil
}
