package cmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/model"
)

func TestRepairCLIExplicitStateAndLiveBoundary(t *testing.T) {
	for _, args := range [][]string{{"status", "--run-id", "x"}, {"ask", "--state-db", filepath.Join(t.TempDir(), "must-not-open.db"), "--run-id", "x"}, {"run", "--state-db", filepath.Join(t.TempDir(), "must-not-open.db"), "--run-id", "x"}} {
		c := newRepairCommand()
		c.SetArgs(args)
		c.SetOut(&bytes.Buffer{})
		c.SetErr(&bytes.Buffer{})
		if err := c.Execute(); err == nil {
			t.Fatalf("unsafe default accepted: %v", args)
		}
		if len(args) > 2 && args[1] == "--state-db" {
			if _, err := os.Stat(args[2]); !os.IsNotExist(err) {
				t.Fatal("database opened before live consent validation")
			}
		}
	}
}
func TestRepairCLIInitPreservesExistingRunAndTenant(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("repair execution uses Linux locking")
	}
	dir := t.TempDir()
	db := filepath.Join(dir, "core.db")
	spec := filepath.Join(dir, "contract.json")
	contract := model.RepairContract{Version: 1, ID: "cli-check", TenantID: 1, Objective: "fix output", Classification: "PUBLIC", BaseFiles: map[string]string{"main.py": "print('{}')"}, AllowedPaths: []string{"main.py"}, Command: []string{"python3", "main.py"}, Cases: []model.RepairCase{{Name: "case", Input: json.RawMessage(`{}`), Expected: json.RawMessage(`{}`)}}, Image: "sha256:" + strings.Repeat("a", 64), MaxAttempts: 2, Deadline: time.Now().Add(time.Minute)}
	data, _ := json.Marshal(contract)
	if err := os.WriteFile(spec, data, 0600); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) (map[string]any, error) {
		cmd := newRepairCommand()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetArgs(append(args, "--state-db", db))
		err := cmd.Execute()
		var result map[string]any
		_ = json.Unmarshal(out.Bytes(), &result)
		return result, err
	}
	r, err := run("init", "--spec", spec)
	if err != nil || r["status"] != "baseline_pending" {
		t.Fatal(r, err)
	}
	if _, err = run("init", "--spec", spec); err == nil {
		t.Fatal("existing run replaced")
	}
	r, err = run("status", "--run-id", "cli-check")
	if err != nil || r["attempts"] != float64(0) {
		t.Fatal(r, err)
	}
	if _, err = run("export", "--run-id", "cli-check", "--out", filepath.Join(dir, "candidate.json")); err == nil {
		t.Fatal("unchecked candidate exported")
	}
}
