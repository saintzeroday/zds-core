package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/saintzeroday/zds-core/chain"
	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/pkg/assessment"
)

func stagingRecoveryState(t *testing.T, root string, last map[string]string) {
	t.Helper()
	if last == nil {
		last = map[string]string{}
	}
	s := stagingState{Enabled: true, DisabledPrincipals: map[string]bool{}, Revoked: map[string]bool{}, DisabledConnectors: map[string]bool{}, Failures: map[string]int{}, Last: last}
	if err := stagingWrite(filepath.Join(root, "state.json"), s); err != nil {
		t.Fatal(err)
	}
}

func TestStagingRecoveryConsistency(t *testing.T) {
	s, a := stagingProofRuntime(t)
	stagingRecoveryState(t, s.root, nil)
	if err := s.recoveryConsistent(); err != nil {
		t.Fatalf("empty initialized custody rejected: %v", err)
	}
	base := stagingProofObservation(t, a, 100, nil)
	baseName := retainStagingProof(t, s, base)
	stagingRecoveryState(t, s.root, map[string]string{base.Snapshot.Source: strings.TrimSuffix(baseName, ".json")})
	if err := s.recoveryConsistent(); err != nil {
		t.Fatalf("healthy baseline rejected: %v", err)
	}
	next := stagingProofObservation(t, a, 101, &base.Snapshot)
	name := retainStagingProof(t, s, next)
	stagingRecoveryState(t, s.root, map[string]string{next.Snapshot.Source: strings.TrimSuffix(name, ".json")})
	if err := s.recoveryConsistent(); err != nil {
		t.Fatalf("healthy continued custody rejected: %v", err)
	}
}

func TestStagingRecoveryRejectsIncompleteCustody(t *testing.T) {
	for _, scenario := range []string{"missing-trust", "corrupt-trust", "stale-last", "unknown-last", "missing-last", "extra-evidence", "missing-evidence", "corrupt-evidence", "foreign-ledger", "missing-ledger-record", "no-ledger", "corrupt-state"} {
		t.Run(scenario, func(t *testing.T) {
			s, a := stagingProofRuntime(t)
			base := stagingProofObservation(t, a, 100, nil)
			baseName := retainStagingProof(t, s, base)
			next := stagingProofObservation(t, a, 101, &base.Snapshot)
			name := retainStagingProof(t, s, next)
			last := map[string]string{next.Snapshot.Source: strings.TrimSuffix(name, ".json")}
			stagingRecoveryState(t, s.root, last)
			if err := s.recoveryConsistent(); err != nil {
				t.Fatal("invalid healthy fixture", err)
			}
			switch scenario {
			case "missing-trust":
				if err := os.Remove(filepath.Join(s.root, "trust.json")); err != nil {
					t.Fatal(err)
				}
			case "corrupt-trust":
				if err := os.WriteFile(filepath.Join(s.root, "trust.json"), []byte("{"), 0600); err != nil {
					t.Fatal(err)
				}
			case "stale-last":
				last[next.Snapshot.Source] = strings.TrimSuffix(baseName, ".json")
				stagingRecoveryState(t, s.root, last)
			case "unknown-last":
				last["unexpected-source"] = "obs-" + strings.Repeat("b", 64)
				stagingRecoveryState(t, s.root, last)
			case "missing-last":
				stagingRecoveryState(t, s.root, nil)
			case "extra-evidence":
				if err := os.WriteFile(filepath.Join(s.root, "evidence", "obs-"+strings.Repeat("b", 64)+".json"), []byte("{}"), 0600); err != nil {
					t.Fatal(err)
				}
			case "missing-evidence":
				if err := os.Remove(filepath.Join(s.root, "evidence", baseName)); err != nil {
					t.Fatal(err)
				}
			case "corrupt-evidence":
				if err := os.WriteFile(filepath.Join(s.root, "evidence", name), []byte("{}"), 0600); err != nil {
					t.Fatal(err)
				}
			case "foreign-ledger":
				_, foreign := stagingProofRuntime(t)
				otherBase := stagingProofObservation(t, foreign, 100, nil)
				_ = stagingProofObservation(t, foreign, 101, &otherBase.Snapshot)
				s.anchor = foreign
			case "missing-ledger-record":
				_, empty := stagingProofRuntime(t)
				s.anchor = empty
			case "no-ledger":
				s.anchor = nil
			case "corrupt-state":
				if err := os.WriteFile(filepath.Join(s.root, "state.json"), []byte("{"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if err := s.recoveryConsistent(); err == nil {
				t.Fatal("incomplete custody accepted")
			}
		})
	}
}

// This fixture runs the real staging initializer and opens the real runtime,
// SQLite migrations, identities and ledger. It does not start any listeners.
func initializedRecoveryRuntime(t *testing.T) *stagingRuntime {
	t.Helper()
	root := filepath.Join(t.TempDir(), "private-runtime")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	admission := []byte(`{"disposition":"ALLOW","capability":"ZDS Core","owners":[]}`)
	path := filepath.Join(t.TempDir(), "fixture-admission.json")
	if err := os.WriteFile(path, admission, 0600); err != nil {
		t.Fatal(err)
	}
	command := newStagingCommand()
	var output bytes.Buffer
	command.SetOut(&output)
	command.SetErr(&output)
	command.SetArgs([]string{"init", "--dir", root, "--graph-admission", path, "--graph-sha256", stagingHash(admission)})
	if err := command.Execute(); err != nil {
		t.Fatal("initialize", err)
	}
	cfg, err := loadStagingConfig(filepath.Join(root, "staging.json"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := newStagingRuntime(root, cfg)
	if err != nil {
		t.Fatal("open runtime", err)
	}
	t.Cleanup(s.close)
	return s
}

func recoverySnapshot(t *testing.T, at int64) (assessment.Snapshot, []byte) {
	t.Helper()
	data := []byte(`{"synthetic":true}`)
	s, err := assessment.Baseline(assessment.Snapshot{TenantID: 1, Source: "staging-nmap", Provenance: "synthetic sanitized sha256:" + stagingHash(data), ObservedAt: at, Scope: []int64{1}, Coverage: []assessment.Coverage{{AssetID: 1, Status: "partial"}}, Assets: []model.Asset{{ID: 1, TenantID: 1, IPAddress: "192.0.2.10"}}})
	if err != nil {
		t.Fatal(err)
	}
	return s, data
}

func recoveryReady(t *testing.T, s *stagingRuntime, want int) {
	t.Helper()
	w := httptest.NewRecorder()
	s.ready(w, httptest.NewRequest("GET", "/readyz", nil))
	if w.Code != want {
		t.Fatalf("readiness=%d want%d body=%s", w.Code, want, w.Body.String())
	}
	var status struct {
		Ready bool `json:"ready"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &status); err != nil || status.Ready != (want == 200) {
		t.Fatalf("invalid readiness response: %s", w.Body.String())
	}
}

func TestStagingRecoveryStartupAndReadinessFailClosed(t *testing.T) {
	s := initializedRecoveryRuntime(t)
	recoveryReady(t, s, 200)
	snapshot, data := recoverySnapshot(t, 100)
	name, err := s.saveObservation(context.Background(), snapshot, data)
	if err != nil {
		t.Fatal(err)
	}
	recoveryReady(t, s, 200)
	if err := os.Remove(filepath.Join(s.root, "evidence", name+".json")); err != nil {
		t.Fatal(err)
	}
	recoveryReady(t, s, 503)
	if !s.degraded.Load() || s.authorize(context.Background(), "staging-nmap") == nil {
		t.Fatal("inconsistent custody did not stop operations")
	}
	s.close()
	if reopened, err := newStagingRuntime(s.root, s.cfg); err == nil {
		reopened.close()
		t.Fatal("startup accepted missing retained evidence")
	}
}

// Inject a filesystem conflict after trustArtifact has read its manifest and
// verified the real ledger proof, immediately before its atomic manifest write.
// This forces an actual rename failure without relying on uid-specific chmod.
type recoveryTrustWriteFault struct {
	chain.ProofExporter
	root, artifact string
	injected       bool
}

func (a *recoveryTrustWriteFault) ExportProof(id string) (*chain.PortableProof, error) {
	p, err := a.ProofExporter.ExportProof(id)
	if err != nil || a.injected {
		return p, err
	}
	if _, err := os.Stat(filepath.Join(a.root, "evidence", a.artifact)); err != nil {
		return p, nil
	}
	path := filepath.Join(a.root, "trust.json")
	if err := os.Rename(path, filepath.Join(a.root, "trust-before-fault.json")); err != nil {
		return nil, err
	}
	if err := os.Mkdir(path, 0700); err != nil {
		return nil, err
	}
	a.injected = true
	return p, nil
}

func (a *recoveryTrustWriteFault) Close() error {
	return a.ProofExporter.(interface{ Close() error }).Close()
}

func TestStagingRecoveryFailedTrustWritePoisonsRuntime(t *testing.T) {
	s := initializedRecoveryRuntime(t)
	snapshot, data := recoverySnapshot(t, 100)
	id, err := assessment.SnapshotID(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	fault := &recoveryTrustWriteFault{ProofExporter: s.anchor.(chain.ProofExporter), root: s.root, artifact: "obs-" + id + ".json"}
	s.anchor = fault
	if _, err := s.saveObservation(context.Background(), snapshot, data); err == nil || !fault.injected || !s.degraded.Load() {
		t.Fatalf("trust write did not fail closed: injected=%v degraded=%v err=%v", fault.injected, s.degraded.Load(), err)
	}
	if _, err := os.Stat(filepath.Join(s.root, "evidence", fault.artifact)); err != nil {
		t.Fatal("partial evidence disappeared instead of being retained", err)
	}
	recoveryReady(t, s, 503)
	if s.authorize(context.Background(), "staging-nmap") == nil {
		t.Fatal("dispatch continued after custody persistence failure")
	}
}

func TestStagingRecoveryControlStateFailurePoisonsRuntime(t *testing.T) {
	s := initializedRecoveryRuntime(t)
	if err := os.WriteFile(filepath.Join(s.root, "state.json"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	s.control(w, httptest.NewRequest("POST", "/api/v1/staging/control", strings.NewReader(`{"kind":"connector","id":"staging-nmap","disabled":true}`)))
	if w.Code != 500 || !s.degraded.Load() {
		t.Fatalf("control state error did not poison runtime: status=%d degraded=%v", w.Code, s.degraded.Load())
	}
	recoveryReady(t, s, 503)
	if s.authorize(context.Background(), "staging-nmap") == nil {
		t.Fatal("dispatch continued after control state failure")
	}
}
