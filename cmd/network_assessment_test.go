package cmd

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
)

func networkCLIFixture(t *testing.T) (string, string, int64) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "synthetic.db")
	db, e := store.Open(path)
	if e != nil {
		t.Fatal(e)
	}
	id, e := db.InsertAsset(&model.Asset{TenantID: 1, Context: "internal", IPAddress: "192.0.2.8", Hostname: "synthetic", FirstSeen: time.Now(), LastSeen: time.Now()})
	if e != nil {
		t.Fatal(e)
	}
	if e = db.Close(); e != nil {
		t.Fatal(e)
	}
	b, e := os.ReadFile("../connector/networkassurance/testdata/ios-report.json")
	if e != nil {
		t.Fatal(e)
	}
	report := filepath.Join(dir, "report.json")
	if e = os.WriteFile(report, b, 0600); e != nil {
		t.Fatal(e)
	}
	return path, report, id
}
func networkExecute(args ...string) ([]byte, error) {
	root := &cobra.Command{Use: "test", SilenceUsage: true, SilenceErrors: true}
	root.AddCommand(newNetworkAssessmentCommand())
	root.SetArgs(append([]string{"network-assessment"}, args...))
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	e := root.Execute()
	return out.Bytes(), e
}
func TestNetworkAssessmentCLI(t *testing.T) {
	db, file, asset := networkCLIFixture(t)
	a := strconv.FormatInt(asset, 10)
	b, e := networkExecute("import", "--db", db, "--tenant", "1", "--asset", a, "--file", file)
	if e != nil {
		t.Fatal(e)
	}
	var result store.NetworkImportResult
	if e = json.Unmarshal(b, &result); e != nil || result.ID <= 0 || len(result.FindingIDs) != 4 {
		t.Fatalf("result %s %v", b, e)
	}
	shown, e := networkExecute("show", "--db", db, "--tenant", "1", "--id", strconv.FormatInt(result.ID, 10))
	if e != nil {
		t.Fatal(e)
	}
	var record store.NetworkAssessment
	if e = json.Unmarshal(shown, &record); e != nil || record.TenantID != 1 || !bytes.Contains(record.Envelope, []byte(`"not_assessed":9`)) {
		t.Fatalf("show %s %v", shown, e)
	}
	for name, args := range map[string][]string{
		"missing_db":     {"import", "--tenant", "1", "--asset", a, "--file", file},
		"missing_tenant": {"import", "--db", db, "--asset", a, "--file", file},
		"missing_asset":  {"import", "--db", db, "--tenant", "1", "--file", file},
		"missing_file":   {"import", "--db", db, "--tenant", "1", "--asset", a},
		"unknown_asset":  {"import", "--db", db, "--tenant", "1", "--asset", "9999", "--file", file},
		"wrong_tenant":   {"import", "--db", db, "--tenant", "2", "--asset", a, "--file", file},
		"wrong_show":     {"show", "--db", db, "--tenant", "2", "--id", strconv.FormatInt(result.ID, 10)},
		"missing_show":   {"show", "--db", db, "--tenant", "1", "--id", "9999"},
		"uri":            {"import", "--db", "file:any?mode=memory", "--tenant", "1", "--asset", a, "--file", file},
		"remote":         {"import", "--db", db, "--tenant", "1", "--asset", a, "--file", "https://example.invalid/report"},
		"glob":           {"import", "--db", db, "--tenant", "1", "--asset", a, "--file", file + "*"},
		"nonexistent_db": {"import", "--db", db + ".missing", "--tenant", "1", "--asset", a, "--file", file},
		"unknown_flag":   {"show", "--made-up", "yes"},
		"args":           {"show", "unexpected", "--db", db, "--tenant", "1", "--id", "1"},
	} {
		t.Run(name, func(t *testing.T) {
			out, e := networkExecute(args...)
			if e == nil || len(out) != 0 || !json.Valid([]byte(e.Error())) {
				t.Fatalf("not honest JSON error: %s %v", out, e)
			}
		})
	}
	malformed := filepath.Join(t.TempDir(), "malformed.json")
	if e = os.WriteFile(malformed, []byte(`{"schema":"wrong"}`), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = networkExecute("import", "--db", db, "--tenant", "1", "--asset", a, "--file", malformed); e == nil {
		t.Fatal("malformed accepted")
	}
	link := filepath.Join(t.TempDir(), "link.json")
	if e = os.Symlink(file, link); e != nil {
		t.Fatal(e)
	}
	if _, e = networkExecute("import", "--db", db, "--tenant", "1", "--asset", a, "--file", link); e == nil {
		t.Fatal("symlink accepted")
	}
}

// The task runner builds the real Core binary once, then supplies only that
// disposable path. Ordinary package tests need not recursively build Core.
func TestNetworkAssessmentCompiledCLI(t *testing.T) {
	binary := os.Getenv("ZDS_NETWORK_TEST_BINARY")
	if binary == "" {
		t.Skip("set ZDS_NETWORK_TEST_BINARY to the compiled Core binary for local roundtrip")
	}
	db, file, asset := networkCLIFixture(t)
	run := func(args ...string) ([]byte, error) {
		t.Helper()
		c := exec.Command(binary, append([]string{"network-assessment"}, args...)...)
		c.Dir = t.TempDir()
		return c.CombinedOutput()
	}
	args := []string{"import", "--db", db, "--tenant", "1", "--asset", strconv.FormatInt(asset, 10), "--file", file}
	b, e := run(args...)
	if e != nil {
		t.Fatalf("compiled import: %s %v", b, e)
	}
	var r store.NetworkImportResult
	if e = json.Unmarshal(b, &r); e != nil || r.ID <= 0 {
		t.Fatalf("compiled result: %s %v", b, e)
	}
	b, e = run(args...)
	if e != nil {
		t.Fatal(e)
	}
	var retry store.NetworkImportResult
	if json.Unmarshal(b, &retry) != nil || !retry.Duplicate || retry.ID != r.ID {
		t.Fatal("compiled retry")
	}
	b, e = run("show", "--db", db, "--tenant", "1", "--id", strconv.FormatInt(r.ID, 10))
	if e != nil {
		t.Fatalf("compiled show: %s %v", b, e)
	}
	var saved store.NetworkAssessment
	if json.Unmarshal(b, &saved) != nil || saved.ReportSHA256 != r.ReportSHA256 || len(saved.FindingIDs) != 4 {
		t.Fatal("compiled scope/read roundtrip")
	}
	for _, bad := range [][]string{{"import", "--tenant", "1", "--asset", "1", "--file", file}, {"show", "--db", db, "--tenant", "2", "--id", strconv.FormatInt(r.ID, 10)}, {"import", "--db", db, "--tenant", "1", "--asset", "99999", "--file", file}} {
		b, e = run(bad...)
		if e == nil || !json.Valid(bytes.TrimSpace(b)) {
			t.Fatalf("compiled invalid should exit with JSON: %s %v", b, e)
		}
	}
	// A real SQLite trigger forces the compiled command's storage failure path.
	conn, err := sql.Open("sqlite", db)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err = conn.Exec(`CREATE TRIGGER cli_fault BEFORE INSERT ON network_assessments BEGIN SELECT RAISE(ABORT,'private injected detail'); END`); err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(file, append(original, ' '), 0600); err != nil {
		t.Fatal(err)
	}
	b, e = run(args...)
	if e == nil || !json.Valid(bytes.TrimSpace(b)) || bytes.Contains(b, []byte("private injected detail")) {
		t.Fatalf("compiled store failure: %s %v", b, e)
	}
	var n int
	if err = conn.QueryRow(`SELECT count(*) FROM network_assessments`).Scan(&n); err != nil || n != 1 {
		t.Fatal("failed CLI import persisted rows")
	}
	if strings.Contains(string(b), file) {
		t.Fatal("error echoed private path")
	}
}
