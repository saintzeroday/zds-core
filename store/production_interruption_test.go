//go:build linux

package store

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/pkg/execution"
	sqlite "modernc.org/sqlite"
)

// These subprocess tests interrupt existing store accessors while SQLite holds
// uncommitted writes. A child-only scalar function in TEMP triggers signals the
// exact boundary over a pipe, then blocks. No source hooks or timing sleeps are
// used. SIGKILL is process loss, not a physical disk/controller power failure.
func productionKillAtTransaction(t *testing.T, mode, path, fixtureRoot string) {
	t.Helper()
	readyRead, readyWrite, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer readyRead.Close()
	defer readyWrite.Close()
	blockRead, blockWrite, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer blockRead.Close()
	defer blockWrite.Close()
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	child := exec.CommandContext(ctx, binary, "-test.run=^TestProductionInterruptionHelper$", "-test.count=1", "-test.timeout=25s")
	child.Env = append(os.Environ(), "ZDS_PRODUCTION_INTERRUPT_CASE="+mode, "ZDS_PRODUCTION_INTERRUPT_DB="+path, "ZDS_PRODUCTION_INTERRUPT_ROOT="+fixtureRoot)
	child.ExtraFiles = []*os.File{readyWrite, blockRead}
	var output bytes.Buffer
	child.Stdout = &output
	child.Stderr = &output
	if err = child.Start(); err != nil {
		t.Fatal(err)
	}
	readyWrite.Close()
	blockRead.Close()
	waited := false
	defer func() {
		if !waited {
			_ = child.Process.Kill()
			_ = child.Wait()
		}
	}()
	reached := make(chan error, 1)
	go func() {
		var marker [1]byte
		_, e := io.ReadFull(readyRead, marker[:])
		if e == nil && marker[0] != 'T' {
			e = errors.New("invalid transaction boundary marker")
		}
		reached <- e
	}()
	select {
	case err = <-reached:
		if err != nil {
			_ = child.Process.Kill()
			waitErr := child.Wait()
			waited = true
			t.Fatalf("child did not reach transaction boundary: %v; wait=%v; output=%s", err, waitErr, output.String())
		}
	case <-ctx.Done():
		_ = child.Process.Kill()
		_ = child.Wait()
		waited = true
		t.Fatalf("transaction boundary deadline: %s", output.String())
	}
	if err = child.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	err = child.Wait()
	waited = true
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		t.Fatalf("expected killed subprocess, got %v: %s", err, output.String())
	}
	status, ok := exit.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
		t.Fatalf("unexpected subprocess exit: %v: %s", err, output.String())
	}
}

func productionRawDB(t *testing.T, path string) *DB {
	t.Helper()
	conn, err := sql.Open("sqlite", path+"?_pragma=journal_mode(WAL)&_pragma=foreign_keys(on)&_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	conn.SetMaxOpenConns(1)
	conn.SetMaxIdleConns(1)
	if err = conn.Ping(); err != nil {
		conn.Close()
		t.Fatal(err)
	}
	return &DB{conn: conn}
}
func productionIntegrity(t *testing.T, db *DB) {
	t.Helper()
	var state string
	if err := db.conn.QueryRow("PRAGMA integrity_check").Scan(&state); err != nil || state != "ok" {
		t.Fatalf("integrity check: %q %v", state, err)
	}
	rows, err := db.conn.Query("PRAGMA foreign_key_check")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	if rows.Next() {
		t.Fatal("foreign key violation after process loss")
	}
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
}
func productionTerminal(before ExecutionRow) ExecutionRow {
	after := before
	now := time.Now()
	after.Status = "completed"
	after.CompletedAt = &now
	after.StepsJSON = `[{"status":"completed","frozen":{"version":1}}]`
	return after
}

// Reuse the existing Authority fixture's grants and exact fixed local tool.
// Calling this after restart reconstructs handles; it cannot erase reservations.
func productionLocalHandle(t *testing.T, db *DB, path, root, journalName string) (*LocalExecution, *localRecorder) {
	t.Helper()
	s := setupSyntheticDB(t, false, 10, db, path, 1)
	backend, err := execution.NewLocalFixtureBackend(root)
	if err != nil {
		t.Fatal(err)
	}
	s.task.Backend = backend.Name()
	s.task.Image = backend.Image()
	s.task.Command = execution.Command{Argv: []string{"sha256sum", "fixture.txt"}}
	s.task.Validation = []execution.Validation{{Name: "fixture-readback", Command: s.task.Command}}
	s.task.ExpectedArtifacts = []string{"sha256.txt"}
	s.action.Target = "fixture.txt"
	s.action.Command = s.task.Command
	s.f.Policy.Backend = backend.Name()
	s.f.Policy.Images = []string{backend.Image()}
	s.f.Policy.Validation = s.task.Validation
	s.f.Action = s.action
	s.p, s.reviewer, s.agent = handlesSynthetic(t, db, s.f)
	s.grant.ID = "local-grant"
	s.grant.RequireApproval = false
	allowSynthetic(t)(s.p.Issue(syntheticContext, s.grant, s.task, s.action))
	s.req.Task = s.task
	s.req.Action = s.action
	s.req.GrantID = s.grant.ID
	journal, err := execution.NewJournal(filepath.Join(root, journalName))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = journal.Close() })
	rec := &localRecorder{journal: journal}
	handle, err := s.p.NewLocalExecution(s.req, backend, rec)
	if err != nil {
		t.Fatal(err)
	}
	return handle, rec
}

// Executed only in a dedicated child. The parent always kills it at the signal;
// returning from a target accessor is a failed synchronization test.
func TestProductionInterruptionHelper(t *testing.T) {
	mode := os.Getenv("ZDS_PRODUCTION_INTERRUPT_CASE")
	if mode == "" {
		t.Skip("subprocess helper")
	}
	path := os.Getenv("ZDS_PRODUCTION_INTERRUPT_DB")
	root := os.Getenv("ZDS_PRODUCTION_INTERRUPT_ROOT")
	if path == "" || root == "" {
		t.Fatal("missing disposable fixture paths")
	}
	err := sqlite.RegisterScalarFunction("production_interrupt_boundary", 0, func(_ *sqlite.FunctionContext, _ []driver.Value) (driver.Value, error) {
		ready := os.NewFile(3, "transaction-ready")
		block := os.NewFile(4, "await-kill")
		if _, err := ready.Write([]byte{'T'}); err != nil {
			return nil, err
		}
		var never [1]byte
		_, err := block.Read(never[:])
		return nil, fmt.Errorf("parent released transaction instead of killing child: %v", err)
	})
	if err != nil {
		t.Fatal(err)
	}
	db := productionRawDB(t, path)
	defer db.Close()
	trigger := func(statement string) {
		t.Helper()
		if _, err := db.conn.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	switch mode {
	case "workflow":
		before, err := db.GetExecutionScoped(1, 1)
		if err != nil {
			t.Fatal(err)
		}
		trigger(`CREATE TEMP TRIGGER production_interrupt AFTER UPDATE OF run_count ON main.workflows BEGIN SELECT production_interrupt_boundary(); END`)
		err = db.CompareAndSwapExecution(*before, productionTerminal(*before))
		t.Fatalf("workflow transaction escaped boundary: %v", err)
	case "connector":
		trigger(`CREATE TEMP TRIGGER production_interrupt AFTER UPDATE OF finding_ids ON main.network_assessments BEGIN SELECT production_interrupt_boundary(); END`)
		_, err := db.ImportNetworkAssessment(1, 1, networkBytes(t))
		t.Fatalf("connector transaction escaped boundary: %v", err)
	case "remediation-result":
		handle, _ := productionLocalHandle(t, db, path, root, "events.jsonl")
		trigger(`CREATE TEMP TRIGGER production_interrupt AFTER INSERT ON main.synthetic_results WHEN NEW.operation='local-result' BEGIN SELECT production_interrupt_boundary(); END`)
		_, err := handle.Run(context.Background())
		t.Fatalf("remediation result escaped boundary: %v", err)
	case "migration":
		trigger(`CREATE TEMP TRIGGER production_interrupt AFTER INSERT ON main.schema_migrations WHEN NEW.version=39 BEGIN SELECT production_interrupt_boundary(); END`)
		err := db.migrate()
		t.Fatalf("migration transaction escaped boundary: %v", err)
	default:
		t.Fatal("unknown interruption case")
	}
}

func TestProductionInterruptionWorkflowCAS(t *testing.T) {
	path := filepath.Join(t.TempDir(), "workflow.sqlite")
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	workflow, before := workflowRows(t, db)
	if before.ID != 1 {
		t.Fatal("fixture execution id")
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	productionKillAtTransaction(t, "workflow", path, t.TempDir())
	db, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	productionIntegrity(t, db)
	row, err := db.GetExecutionScoped(before.ID, 1)
	if err != nil || row.Status != before.Status || row.StepsJSON != before.StepsJSON || row.CompletedAt != nil {
		t.Fatalf("partial workflow result survived: %+v %v", row, err)
	}
	wf, err := db.GetWorkflow(workflow, 1)
	if err != nil || wf.RunCount != 0 {
		t.Fatalf("partial workflow counter survived: %+v %v", wf, err)
	}
	after := productionTerminal(before)
	if err = db.CompareAndSwapExecution(before, after); err != nil {
		t.Fatal(err)
	}
	if err = db.CompareAndSwapExecution(before, after); !errors.Is(err, ErrWorkflowConflict) {
		t.Fatalf("stale completion replay: %v", err)
	}
	wf, err = db.GetWorkflow(workflow, 1)
	if err != nil || wf.RunCount != 1 {
		t.Fatal("completion did not commit exactly once")
	}
	t.Log("AUTO_RECOVERABLE: SQLite workflow terminal-row/counter transaction rolled back after SIGKILL; exact CAS completion then succeeds once. No external workflow action was tested here.")
}

func TestProductionInterruptionConnectorImport(t *testing.T) {
	path := filepath.Join(t.TempDir(), "import.sqlite")
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	asset := networkAsset(t, db, 1, "192.0.2.1")
	if asset != 1 {
		t.Fatal("fixture asset id")
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	productionKillAtTransaction(t, "connector", path, t.TempDir())
	db, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	productionIntegrity(t, db)
	for _, table := range []string{"network_assessments", "findings"} {
		if n := scalarSynthetic(t, db, "SELECT COUNT(*) FROM "+table); n != 0 {
			t.Fatalf("partial import survived in %s: %d", table, n)
		}
	}
	first, err := db.ImportNetworkAssessment(1, asset, networkBytes(t))
	if err != nil || first == nil || first.Duplicate || len(first.FindingIDs) == 0 {
		t.Fatalf("import recovery: %+v %v", first, err)
	}
	again, err := db.ImportNetworkAssessment(1, asset, networkBytes(t))
	if err != nil || !again.Duplicate || again.ID != first.ID {
		t.Fatalf("import replay not deduplicated: %+v %v", again, err)
	}
	if n := scalarSynthetic(t, db, "SELECT COUNT(*) FROM findings"); n != int64(len(first.FindingIDs)) {
		t.Fatal("duplicate findings after import recovery")
	}
	if got, err := db.GetNetworkAssessment(first.ID, 2); err != nil || got != nil {
		t.Fatal("cross-tenant recovered import")
	}
	t.Log("AUTO_RECOVERABLE: real Network Assurance import transaction rolled back both report and findings at precommit SIGKILL; retry and duplicate import remain bounded. No network acquisition was running.")
}

func TestProductionInterruptionRemediationClaim(t *testing.T) {
	path := filepath.Join(t.TempDir(), "remediation.sqlite")
	root := t.TempDir()
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = productionLocalHandle(t, db, path, root, "prepare.jsonl")
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	productionKillAtTransaction(t, "remediation-result", path, root)
	db, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	productionIntegrity(t, db)
	if n := scalarSynthetic(t, db, `SELECT COUNT(*) FROM synthetic_reservations WHERE request_key='request-1' AND state='reserved'`); n != 1 {
		t.Fatal("durable dispatch claim lost")
	}
	if n := scalarSynthetic(t, db, `SELECT COUNT(*) FROM synthetic_results WHERE operation='local-result'`); n != 0 {
		t.Fatal("partial terminal result accepted")
	}
	if n := scalarSynthetic(t, db, `SELECT COUNT(*) FROM audit_events WHERE action='execution.local-result'`); n != 0 {
		t.Fatal("partial terminal audit accepted")
	}
	if n := scalarSynthetic(t, db, `SELECT COUNT(*) FROM synthetic_results WHERE operation='local-dispatch' AND json_extract(result_json,'$.Outcome')='allow'`); n != 1 {
		t.Fatal("dispatch authority not durably preserved")
	}
	raw, err := os.ReadFile(filepath.Join(root, "events.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	completed := 0
	for _, line := range bytes.Split(bytes.TrimSpace(raw), []byte{'\n'}) {
		var e execution.Event
		if err = json.Unmarshal(line, &e); err != nil {
			t.Fatal(err)
		}
		if e.Type == "command.completed" {
			completed++
		}
	}
	if completed != 2 {
		t.Fatalf("expected fixed SHA256 action and validation completed before kill, got %d", completed)
	}
	handle, rec := productionLocalHandle(t, db, path, root, "replay.jsonl")
	out, err := handle.Run(context.Background())
	if !errors.Is(err, execution.ErrDenied) || out.Status != "denied" || rec.count("command.started") != 0 {
		t.Fatalf("ambiguous prior effect replayed: status=%s error=%v started=%d", out.Status, err, rec.count("command.started"))
	}
	t.Log("FAILS_CLOSED_REPAIR_REQUIRED: harmless fixed-tool action completed before terminal-result SIGKILL; claim survived, result/audit rolled back, fresh handle denied replay. Operator reconciliation is required; not automatic successful remediation.")
}

func TestProductionInterruptionMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "migration.sqlite")
	db := productionRawDB(t, path)
	if _, err := db.conn.Exec(`CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY,applied_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP)`); err != nil {
		t.Fatal(err)
	}
	// Build a disposable schema-38 fixture from the unchanged production SQL.
	// The interrupted forward step itself calls the real migrate implementation.
	for _, m := range migrations {
		if m.version >= 39 {
			continue
		}
		tx, err := db.conn.Begin()
		if err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(m.sql); err != nil {
			tx.Rollback()
			t.Fatal(err)
		}
		if _, err = tx.Exec(`INSERT INTO schema_migrations(version) VALUES(?)`, m.version); err != nil {
			tx.Rollback()
			t.Fatal(err)
		}
		if err = tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	productionKillAtTransaction(t, "migration", path, t.TempDir())
	db = productionRawDB(t, path)
	productionIntegrity(t, db)
	version, err := db.SchemaVersion()
	if err != nil || version != 38 {
		t.Fatalf("partial migration marker accepted: %d %v", version, err)
	}
	if n := scalarSynthetic(t, db, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='network_assessments'`); n != 0 {
		t.Fatal("partial migration DDL survived")
	}
	db.Close()
	db, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	productionIntegrity(t, db)
	version, err = db.SchemaVersion()
	if err != nil || version != migrations[len(migrations)-1].version {
		t.Fatalf("migration retry failed: %d %v", version, err)
	}
	if n := scalarSynthetic(t, db, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='network_assessments'`); n != 1 {
		t.Fatal("migration did not recover table")
	}
	t.Log("AUTO_RECOVERABLE: actual migration 39 DDL and version insert rolled back together under SIGKILL; normal Open reran it successfully. This covers the selected transactional migration only.")
}
