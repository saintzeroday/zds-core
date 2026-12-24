package operator_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/chain"
	"github.com/saintzeroday/zds-core/pkg/execution"
	"github.com/saintzeroday/zds-core/pkg/operator"
	"github.com/saintzeroday/zds-core/store"
)

type diagnosticFixture struct {
	db        *store.DB
	a         chain.ProofExporter
	h         *operator.DiagnosticHost
	c         operator.DiagnosticConfig
	root      string
	closeOnce sync.Once
}

func diagnosticConfig() operator.DiagnosticConfig {
	return operator.DiagnosticConfig{TenantID: 1, TaskID: "public-diagnostic", Principal: "owner", Subject: "worker", Approver: "reviewer", NotBefore: time.Now().UTC().Add(-time.Minute), ExpiresAt: time.Now().UTC().Add(time.Hour), Allow: true, RequireApproval: true}
}
func openDiagnostic(t *testing.T, root string, c operator.DiagnosticConfig) *diagnosticFixture {
	t.Helper()
	db, err := store.Open(filepath.Join(root, "test.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	a, err := chain.Open(filepath.Join(root, "ledger"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := execution.NewLocalFixtureBackend(root)
	if err != nil {
		t.Fatal(err)
	}
	h, err := operator.NewDiagnosticHost(db, c, b, a.(chain.ProofExporter))
	if err != nil {
		t.Fatal(err)
	}
	f := &diagnosticFixture{db: db, a: a.(chain.ProofExporter), h: h, c: c, root: root}
	t.Cleanup(func() { f.close() })
	return f
}
func (f *diagnosticFixture) close() {
	f.closeOnce.Do(func() {
		_ = f.db.Close()
		_ = f.a.(interface{ Close() error }).Close()
	})
}
func startDiagnostic(t *testing.T, f *diagnosticFixture) *operator.DiagnosticRun {
	t.Helper()
	r, err := f.h.Start(context.Background(), operator.DiagnosticIntent)
	if err != nil {
		t.Fatal(err)
	}
	return r
}
func diagnosticEffects(t *testing.T, root string) int {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(root, "test.sqlite")+"?_pragma=busy_timeout(5000)&mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n int
	if err = db.QueryRow(`SELECT count(*) FROM synthetic_results WHERE operation='local-result'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}
func approveDiagnostic(t *testing.T, f *diagnosticFixture, r *operator.DiagnosticRun) {
	t.Helper()
	if err := f.h.Approve(context.Background(), r, f.c.Approver, time.Now().UTC().Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
}

func TestDiagnosticRoundTripReopenOffline(t *testing.T) {
	ctx := context.Background()
	c := diagnosticConfig()
	root := t.TempDir()
	f := openDiagnostic(t, root, c)
	r := startDiagnostic(t, f)
	v, err := r.Snapshot(ctx)
	if err != nil || v.Status != "paused" || v.Receipt != nil || diagnosticEffects(t, root) != 0 {
		t.Fatal(v, err)
	}
	if err = f.h.Approve(ctx, r, "worker", time.Now().Add(time.Minute)); err == nil {
		t.Fatal("wrong actor approved")
	}
	f.close()
	f = openDiagnostic(t, root, c)
	r, err = f.h.Open(ctx, r.ID())
	if err != nil {
		t.Fatal(err)
	}
	approveDiagnostic(t, f, r)
	f.close()
	f = openDiagnostic(t, root, c)
	r, err = f.h.Open(ctx, r.ID())
	if err != nil {
		t.Fatal(err)
	}
	v, err = r.Resume(ctx)
	if err != nil || v.Status != "completed" || v.Receipt == nil {
		t.Fatal(v, err)
	}
	if diagnosticEffects(t, root) != 1 {
		t.Fatal("expected exactly one local result")
	}
	if _, err = r.Resume(ctx); err == nil {
		t.Fatal("terminal replay")
	}
	e := v.Receipt.Evidence
	want := sha256.Sum256([]byte("ZDS Core public local diagnostic fixture v1\n"))
	if e.FixtureSHA256 != want || string(e.Artifact) != fmt.Sprintf("%x  fixture.txt\n", want) || bytes.Count(e.Journal, []byte(`"type":"command.started"`)) != 2 {
		t.Fatal("missing real tool and readback evidence")
	}
	// A second execution cannot adopt the first execution's signed receipt.
	original, err := f.db.GetExecutionScoped(r.ID(), c.TenantID)
	if err != nil {
		t.Fatal(err)
	}
	second := startDiagnostic(t, f)
	rawDB, err := sql.Open("sqlite", filepath.Join(root, "test.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = rawDB.Exec(`UPDATE workflow_executions SET steps_json=?,status='completed' WHERE id=?`, original.StepsJSON, second.ID())
	rawDB.Close()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := second.Snapshot(ctx); err == nil {
		t.Fatal("receipt replayed across executions")
	}
	if diagnosticEffects(t, root) != 1 {
		t.Fatal("second start dispatched")
	}
	raw, _ := json.Marshal(v.Receipt)
	pin, err := f.a.ExportProof(fmt.Sprintf("operator:1:%x", sha256.Sum256([]byte(c.TaskID))))
	if err != nil {
		t.Fatal(err)
	}
	key := append([]byte(nil), pin.Block.SignerPubKey[:]...)
	f.close()
	if err = os.Rename(filepath.Join(root, "ledger"), filepath.Join(root, "unavailable-ledger")); err != nil {
		t.Fatal(err)
	}
	if err = operator.VerifyDiagnosticReceipt(raw, 1, c.TaskID, key); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"artifact", "journal", "action", "time", "signature", "key", "task", "tenant", "extra"} {
		t.Run(kind, func(t *testing.T) {
			var p operator.DiagnosticReceipt
			if err := json.Unmarshal(raw, &p); err != nil {
				t.Fatal(err)
			}
			k := bytes.Clone(key)
			task := c.TaskID
			tenant := int64(1)
			switch kind {
			case "artifact":
				p.Evidence.Artifact[0] ^= 1
			case "journal":
				p.Evidence.Journal[0] ^= 1
			case "action":
				p.Evidence.Request.Action.Target = "other"
			case "time":
				p.Evidence.Result.StartedAt = p.Evidence.Result.StartedAt.Add(time.Second)
			case "signature":
				p.Proof.Block.Signature[0] ^= 1
			case "key":
				k[0] ^= 1
			case "task":
				task = "other"
			case "tenant":
				tenant = 2
			}
			b, _ := json.Marshal(p)
			if kind == "extra" {
				b = append(b[:len(b)-1], []byte(`,"extra":true}`)...)
			}
			if operator.VerifyDiagnosticReceipt(b, tenant, task, k) == nil {
				t.Fatal("tamper accepted")
			}
		})
	}
}

func TestDiagnosticDenyExpiryScopeAndAllow(t *testing.T) {
	for _, kind := range []string{"deny", "cancel", "expired-approval", "expired-grant", "allow", "wrong-policy", "wrong-intent"} {
		t.Run(kind, func(t *testing.T) {
			ctx := context.Background()
			c := diagnosticConfig()
			if kind == "deny" {
				c.Allow = false
			}
			if kind == "allow" {
				c.RequireApproval = false
			}
			if kind == "expired-grant" {
				c.ExpiresAt = time.Now().Add(-time.Second)
			}
			f := openDiagnostic(t, t.TempDir(), c)
			if kind == "wrong-intent" {
				if _, err := f.h.Start(ctx, "run arbitrary command"); err == nil {
					t.Fatal("unknown tool accepted")
				}
				return
			}
			r := startDiagnostic(t, f)
			switch kind {
			case "cancel":
				if err := f.h.Deny(ctx, r); err != nil {
					t.Fatal(err)
				}
				if _, err := r.Resume(ctx); err == nil {
					t.Fatal("cancel resumed")
				}
				repeated := startDiagnostic(t, f)
				v, err := repeated.Snapshot(ctx)
				if err != nil || v.Status != "failed" {
					t.Fatal("cancelled task restarted", v, err)
				}
			case "expired-approval":
				if err := f.h.Approve(ctx, r, c.Approver, time.Now().Add(150*time.Millisecond)); err != nil {
					t.Fatal(err)
				}
				time.Sleep(200 * time.Millisecond)
				v, err := r.Resume(ctx)
				if err != nil || v.Status != "failed" {
					t.Fatal(v, err)
				}
			case "wrong-policy":
				c.Approver = "other"
				b, err := execution.NewLocalFixtureBackend(f.root)
				if err != nil {
					t.Fatal(err)
				}
				h, err := operator.NewDiagnosticHost(f.db, c, b, f.a)
				if err != nil {
					t.Fatal(err)
				}
				if _, err = h.Open(ctx, r.ID()); err == nil {
					t.Fatal("changed policy adopted")
				}
			case "allow":
				v, err := r.Snapshot(ctx)
				if err != nil || v.Status != "completed" || v.Receipt == nil {
					t.Fatal(v, err)
				}
				if diagnosticEffects(t, f.root) != 1 {
					t.Fatal("no real allow effect")
				}
				return
			default:
				v, err := r.Snapshot(ctx)
				if err != nil || v.Status != "failed" {
					t.Fatal(v, err)
				}
			}
			if diagnosticEffects(t, f.root) != 0 {
				t.Fatal("denied request caused effect")
			}
		})
	}
}

func TestDiagnosticConcurrentResumeAndPersistenceFailure(t *testing.T) {
	for _, failure := range []bool{false, true} {
		t.Run(fmt.Sprint(failure), func(t *testing.T) {
			ctx := context.Background()
			f := openDiagnostic(t, t.TempDir(), diagnosticConfig())
			r := startDiagnostic(t, f)
			approveDiagnostic(t, f, r)
			if failure {
				db, err := sql.Open("sqlite", filepath.Join(f.root, "test.sqlite"))
				if err != nil {
					t.Fatal(err)
				}
				defer db.Close()
				_, err = db.Exec(`CREATE TRIGGER reject_diagnostic_output BEFORE UPDATE ON workflow_executions WHEN json_extract(NEW.steps_json,'$[1].status')='completed' BEGIN SELECT RAISE(ABORT,'injected output persistence failure'); END`)
				if err != nil {
					t.Fatal(err)
				}
				if _, err = r.Resume(ctx); err == nil {
					t.Fatal("failed persistence hidden")
				}
				if _, err = r.Resume(ctx); err == nil {
					t.Fatal("ambiguous effect replayed")
				}
			} else {
				// Independent DB and host handles, one shared trusted local signing ledger.
				db, err := store.Open(filepath.Join(f.root, "test.sqlite"))
				if err != nil {
					t.Fatal(err)
				}
				defer db.Close()
				b, err := execution.NewLocalFixtureBackend(f.root)
				if err != nil {
					t.Fatal(err)
				}
				h, err := operator.NewDiagnosticHost(db, f.c, b, f.a)
				if err != nil {
					t.Fatal(err)
				}
				other, err := h.Open(ctx, r.ID())
				if err != nil {
					t.Fatal(err)
				}
				var wg sync.WaitGroup
				success := make(chan bool, 2)
				for _, run := range []*operator.DiagnosticRun{r, other} {
					wg.Add(1)
					go func() { defer wg.Done(); v, err := run.Resume(ctx); success <- err == nil && v.Status == "completed" }()
				}
				wg.Wait()
				close(success)
				n := 0
				for b := range success {
					if b {
						n++
					}
				}
				if n != 1 {
					t.Fatalf("winners %d", n)
				}
			}
			if diagnosticEffects(t, f.root) != 1 {
				t.Fatal("duplicate or missing actual result")
			}
		})
	}
}

func TestDiagnosticCrashHelper(t *testing.T) {
	root := os.Getenv("ZDS_OPERATOR_CRASH_FIXTURE")
	if root == "" {
		return
	}
	var c operator.DiagnosticConfig
	raw, err := os.ReadFile(filepath.Join(root, "public-policy.json"))
	if err != nil || json.Unmarshal(raw, &c) != nil {
		os.Exit(30)
	}
	f := openDiagnostic(t, root, c)
	r := startDiagnostic(t, f)
	approveDiagnostic(t, f, r)
	if err = os.WriteFile(filepath.Join(root, "execution-id.json"), []byte(fmt.Sprint(r.ID())), 0600); err != nil {
		os.Exit(31)
	}
	os.Exit(23) // abrupt process exit; intentionally bypass all DB/ledger cleanup
}
func TestDiagnosticAbruptProcessReopen(t *testing.T) {
	root := t.TempDir()
	c := diagnosticConfig()
	raw, _ := json.Marshal(c)
	if err := os.WriteFile(filepath.Join(root, "public-policy.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestDiagnosticCrashHelper$")
	cmd.Env = append(os.Environ(), "ZDS_OPERATOR_CRASH_FIXTURE="+root)
	out, err := cmd.CombinedOutput()
	exit, ok := err.(*exec.ExitError)
	if !ok || exit.ExitCode() != 23 {
		t.Fatalf("crash helper %v %s", err, out)
	}
	if diagnosticEffects(t, root) != 0 {
		t.Fatal("approval dispatched")
	}
	raw, err = os.ReadFile(filepath.Join(root, "execution-id.json"))
	if err != nil {
		t.Fatal(err)
	}
	var id int64
	if json.Unmarshal(raw, &id) != nil {
		t.Fatal("invalid saved id")
	}
	f := openDiagnostic(t, root, c)
	r, err := f.h.Open(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	v, err := r.Resume(context.Background())
	if err != nil || v.Status != "completed" || diagnosticEffects(t, root) != 1 {
		t.Fatal(v, err)
	}
}
