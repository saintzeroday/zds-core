//go:build eval

// Package eval provides a private evaluation harness for ZDS Core.
// These tests define known-good behaviors that any agent-generated code
// must preserve. Run with: go test -tags eval ./eval -count=1 -v
//
// Purpose: detect when agent changes break expected behavior.
// Each test represents a real ZDS task with a known-correct outcome.
// Build tag "eval" prevents these from running during normal "go test ./..."
package eval

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// eval01: Binary builds successfully
func TestEval_BinaryBuilds(t *testing.T) {
	t.Helper()
	cmd := exec.Command("go", "build", "-o", "/dev/null", ".")
	cmd.Dir = ".."
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("binary build failed: %v\n%s", err, out)
	}
}

// eval02: Vet passes clean
func TestEval_VetClean(t *testing.T) {
	cmd := exec.Command("go", "vet", "./...")
	cmd.Dir = ".."
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go vet failed: %v\n%s", err, out)
	}
}

// eval03: All existing tests pass
func TestEval_AllTestsPass(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping full test suite in short mode")
	}
	cmd := exec.Command("go", "test", "./...", "-count=1", "-timeout", "300s")
	cmd.Dir = ".."
	out, err := cmd.CombinedOutput()
	if err != nil {
		// Extract only failed packages for readability
		lines := strings.Split(string(out), "\n")
		var failures []string
		for _, line := range lines {
			if strings.HasPrefix(line, "FAIL") || strings.Contains(line, "FAIL") {
				failures = append(failures, line)
			}
		}
		t.Fatalf("test suite failed:\n%s", strings.Join(failures, "\n"))
	}
}

// eval04: Database opens and migrates without error
func TestEval_DatabaseMigration(t *testing.T) {
	cmd := exec.Command("go", "test", "-json", "-run", "^TestSchemaVersion$", "-count=1", "./store")
	cmd.Dir = ".."
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("store open/migration failed: %v\n%s", err, out)
	}
	m, err := parseTestResults(out, "TestSchemaVersion")
	if err != nil || m.Passed != 1 || m.Total != 1 {
		t.Fatalf("migration test did not pass: results=%+v, error=%v", m, err)
	}
}

// eval05: CLI help command works (binary is functional)
func TestEval_CLIHelp(t *testing.T) {
	// Build a temp binary
	tmp := t.TempDir()
	bin := tmp + "/zds-core"
	build := exec.Command("go", "build", "-o", bin, ".")
	build.Dir = ".."
	out, err := build.CombinedOutput()
	if err != nil {
		t.Fatalf("build failed: %v\n%s", err, out)
	}

	// Run help
	cmd := exec.Command(bin, "--help")
	out, err = cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("--help failed: %v\n%s", err, out)
	}

	// Verify key subcommands exist in help output
	help := string(out)
	expected := []string{"discover", "scan", "serve", "export"}
	for _, sub := range expected {
		if !strings.Contains(help, sub) {
			t.Errorf("--help missing subcommand %q", sub)
		}
	}
}

// eval06: Feed parsers handle real fixture data
func TestEval_FeedParsers(t *testing.T) {
	cmd := exec.Command("go", "test", "-run", "Test", "-count=1", "./feed")
	cmd.Dir = ".."
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("feed tests failed: %v\n%s", err, out)
	}
}

// eval07: Scanner tests pass (discovery, enrichment, AD)
func TestEval_Scanners(t *testing.T) {
	cmd := exec.Command("go", "test", "-count=1", "./scanner")
	cmd.Dir = ".."
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("scanner tests failed: %v\n%s", err, out)
	}
}

// eval08: EDR provider interface is implemented by all providers
func TestEval_EDRProviders(t *testing.T) {
	cmd := exec.Command("go", "test", "-count=1", "./edr/...")
	cmd.Dir = ".."
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("edr tests failed: %v\n%s", err, out)
	}
}

// eval09: Export tests pass (OSCAL, SBOM, CSAF)
func TestEval_Exports(t *testing.T) {
	cmd := exec.Command("go", "test", "-count=1", "./export")
	cmd.Dir = ".."
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("export tests failed: %v\n%s", err, out)
	}
}

// eval10: Model package tests pass (data structures, validation)
func TestEval_Models(t *testing.T) {
	cmd := exec.Command("go", "test", "-count=1", "./model")
	cmd.Dir = ".."
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("model tests failed: %v\n%s", err, out)
	}
}

// eval11: Web handler tests pass
func TestEval_WebHandlers(t *testing.T) {
	cmd := exec.Command("go", "test", "-count=1", "./web")
	cmd.Dir = ".."
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("web handler tests failed: %v\n%s", err, out)
	}
}

// eval12: Backup/integrity tests pass
func TestEval_BackupIntegrity(t *testing.T) {
	cmd := exec.Command("go", "test", "-count=1", "./backup", "./integrity")
	cmd.Dir = ".."
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("backup/integrity tests failed: %v\n%s", err, out)
	}
}

// eval13: API server tests pass
func TestEval_APIServer(t *testing.T) {
	cmd := exec.Command("go", "test", "-count=1", "./api")
	cmd.Dir = ".."
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("api tests failed: %v\n%s", err, out)
	}
}

// eval14: No secrets in committed files
func TestEval_NoSecretsCommitted(t *testing.T) {
	patterns := []string{
		"password=",
		"api_key=",
		"secret_key=",
		"AWS_SECRET",
		"PRIVATE_KEY",
	}

	cmd := exec.Command("git", "ls-files")
	cmd.Dir = ".."
	out, err := cmd.Output()
	if err != nil {
		t.Skip("not a git repo")
	}

	files := strings.Split(strings.TrimSpace(string(out)), "\n")
	for _, f := range files {
		// Skip binary, fixture, vendor, docs, release, and non-source files
		if strings.HasSuffix(f, ".db") || strings.HasSuffix(f, ".exe") ||
			strings.Contains(f, "fixtures/") || strings.Contains(f, "vendor/") ||
			strings.HasSuffix(f, ".mod") || strings.HasSuffix(f, ".sum") ||
			strings.HasSuffix(f, ".md") || strings.HasSuffix(f, ".txt") ||
			strings.Contains(f, "zds-release/") || strings.Contains(f, "docs/") ||
			strings.Contains(f, "ai-skin/") || strings.Contains(f, "saintblockchain/") ||
			strings.Contains(f, "szdnft/") ||
			strings.HasSuffix(f, "_test.go") {
			continue
		}
		// Skip compiled binaries
		ext := strings.ToLower(f[strings.LastIndex(f, ".")+1:])
		if ext == f { // no extension = likely binary
			info, err := os.Stat("../" + f)
			if err == nil && info.Size() > 1024*1024 { // >1MB = binary
				continue
			}
		}

		content, err := os.ReadFile("../" + f)
		if err != nil {
			continue
		}

		for _, pat := range patterns {
			if strings.Contains(strings.ToLower(string(content)), strings.ToLower(pat)) {
				// Check it's not in a test or example context
				lines := strings.Split(string(content), "\n")
				for i, line := range lines {
					lower := strings.ToLower(line)
					if strings.Contains(lower, strings.ToLower(pat)) &&
						!strings.Contains(lower, "test") &&
						!strings.Contains(lower, "example") &&
						!strings.Contains(lower, "//") &&
						!strings.Contains(lower, "mock") {
						t.Errorf("potential secret in %s:%d matching pattern %q", f, i+1, pat)
					}
				}
			}
		}
	}
}

// eval15: go.mod is tidy
func TestEval_GoModTidy(t *testing.T) {
	// -diff checks both module files without rewriting either, even on failure.
	cmd := exec.Command("go", "mod", "tidy", "-diff")
	cmd.Dir = ".."
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go mod tidy -diff failed: %v\n%s", err, out)
	}
}

// evalMetrics captures pass/fail counts for reporting
type evalMetrics struct {
	Total   int      `json:"total"`
	Passed  int      `json:"passed"`
	Failed  int      `json:"failed"`
	Skipped int      `json:"skipped"`
	Names   []string `json:"failed_names,omitempty"`
}

// parseTestResults counts top-level test outcomes, not package events,
// subtests, or strings printed by nested commands.
func parseTestResults(out []byte, prefix string) (evalMetrics, error) {
	m := evalMetrics{}
	decoder := json.NewDecoder(bytes.NewReader(out))
	for {
		var event struct {
			Action string
			Test   string
		}
		if err := decoder.Decode(&event); err != nil {
			if err == io.EOF {
				break
			}
			return m, fmt.Errorf("decode test results: %w", err)
		}
		if !strings.HasPrefix(event.Test, prefix) || strings.Contains(event.Test, "/") || event.Test == "TestEval_Report" {
			continue
		}
		switch event.Action {
		case "pass":
			m.Total++
			m.Passed++
		case "fail":
			m.Total++
			m.Failed++
			m.Names = append(m.Names, event.Test)
		case "skip":
			m.Total++
			m.Skipped++
		}
	}
	if m.Passed+m.Failed == 0 {
		return m, fmt.Errorf("no completed tests matching %q", prefix)
	}
	return m, nil
}

// TestEval_Report produces a JSON summary when explicitly enabled.
func TestEval_Report(t *testing.T) {
	if os.Getenv("ZDS_EVAL_REPORT") != "1" {
		t.Skip("set ZDS_EVAL_REPORT=1 to generate report")
	}

	cmd := exec.Command("go", "test", "-tags", "eval", "-json", "./", "-count=1", "-run", "^TestEval_")
	cmd.Dir = "."
	cmd.Env = append(os.Environ(), "ZDS_EVAL_REPORT=0") // prevent recursion
	out, err := cmd.CombinedOutput()

	m, parseErr := parseTestResults(out, "TestEval_")
	if parseErr != nil {
		t.Fatalf("invalid eval results: %v (go test error: %v)", parseErr, err)
	}

	report, marshalErr := json.MarshalIndent(m, "", "  ")
	if marshalErr != nil {
		t.Fatalf("encode eval report: %v", marshalErr)
	}
	reportPath := "../eval-report.json"
	if err2 := os.WriteFile(reportPath, report, 0644); err2 != nil {
		t.Fatalf("write eval report: %v", err2)
	}

	t.Logf("Eval results: %d/%d passed", m.Passed, m.Total)
	if err != nil || m.Failed != 0 {
		t.Fatalf("evals failed: %v\n%s", err, report)
	}
}
