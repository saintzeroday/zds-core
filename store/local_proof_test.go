package store

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"

	"github.com/saintzeroday/zds-core/chain"
	"github.com/saintzeroday/zds-core/pkg/execution"
	"github.com/saintzeroday/zds-core/pkg/proof"
)

func runLocalProof(t *testing.T, approval bool) (*localFixture, execution.ExecutionResult, []byte, LocalProofPolicy) {
	t.Helper()
	f := setupLocal(t, approval, func(task *execution.TaskSpec) {
		task.Prompt = "Hash this supplied public fixture with the fixed local tool"
	})
	path := filepath.Join(t.TempDir(), "journal.jsonl")
	j, err := execution.NewJournal(path)
	if err != nil {
		t.Fatal(err)
	}
	f.rec.journal = j
	if approval {
		if _, err := f.h.Run(context.Background()); !errors.Is(err, execution.ErrApprovalRequired) {
			t.Fatal("missing approval did not pause", err)
		}
		f.approve(t)
	}
	r, err := f.h.Run(context.Background())
	if closeErr := j.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return f, r, data, LocalProofPolicy{VerifierID: "host-independent-go-sha256", InputSHA256: sha256.Sum256(f.s.task.Inputs["fixture.txt"])}
}

func localProofAnchor(t *testing.T) chain.Anchor {
	t.Helper()
	a, err := chain.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := a.(interface{ Close() error }).Close(); err != nil {
			t.Error(err)
		}
	})
	return a
}

func TestLocalProofRealExecutionEndToEnd(t *testing.T) {
	for _, approval := range []bool{false, true} {
		name := "allow"
		if approval {
			name = "approval-resume"
		}
		t.Run(name, func(t *testing.T) {
			f, r, journal, policy := runLocalProof(t, approval)
			before := snapshotSynthetic(t, f.s.db)
			request, err := f.h.ProofRequest(localFinding())
			if err != nil {
				t.Fatal(err)
			}
			a := localProofAnchor(t)
			receipt, measurement, err := f.h.CreateProof(context.Background(), localFinding(), a, policy, r.Artifacts[0].Data, journal)
			if err != nil {
				t.Fatal(err)
			}
			if receipt == nil || len(receipt.Lifecycle.Input.Evidence) != 3 || receipt.Lifecycle.Input.Remediation != request.Remediation {
				t.Fatal("handoff linkage lost")
			}
			sidecars := append([]proof.EvidenceInput(nil), request.Evidence...)
			sidecars = append(sidecars, proof.EvidenceInput{Reference: receipt.Lifecycle.Input.Evidence[1], Data: r.Artifacts[0].Data}, proof.EvidenceInput{Reference: receipt.Lifecycle.Input.Evidence[2], Data: journal})
			if err := proof.VerifyEvidenceSet(receipt, request.RemediationData, sidecars, measurement); err != nil {
				t.Fatal(err)
			}
			if receipt.Lifecycle.Verification.Evidence != measurement.Reference || proof.VerifyEvidence(measurement) != nil {
				t.Fatal("missing measured verification")
			}
			if receipt.Lifecycle.Input.Evidence[1].Digest != sha256.Sum256(r.Artifacts[0].Data) || receipt.Lifecycle.Input.Evidence[2].Digest != sha256.Sum256(journal) {
				t.Fatal("artifact/journal not bound")
			}
			// Obtain the exact key from our separate trusted local ledger handle, before
			// accepting portable bytes. No trust is adopted from a submitted receipt.
			pin, err := a.(chain.ProofExporter).ExportProof(request.RecordID)
			if err != nil {
				t.Fatal(err)
			}
			expect := proof.Expectations{RecordID: request.RecordID, Finding: request.Remediation.Finding, VerifierID: policy.VerifierID, Checks: policy.Checks(), SigningKey: append(ed25519.PublicKey(nil), pin.Block.SignerPubKey[:]...)}
			raw, err := proof.Encode(receipt)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := proof.VerifyOffline(raw, expect); err != nil {
				t.Fatal(err)
			}
			// Receipt/expectations can be persisted and read back without execution or DB.
			path := filepath.Join(t.TempDir(), "receipt.json")
			if err := os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			saved, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := proof.VerifyOffline(saved, expect); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(before, snapshotSynthetic(t, f.s.db)) {
				t.Fatal("proof changed settled Authority semantics")
			}
			if f.h.result.Status != "awaiting_review" || localFinding().State != "in_remediation" {
				t.Fatal("verification accepted execution/finding automatically")
			}
			for _, kind := range []string{"action", "principal-sidecar", "tool-sidecar", "decision-sidecar", "approval-sidecar", "intent-sidecar", "result", "journal", "verification", "timestamp", "hash", "key", "scope", "incorrect-check"} {
				t.Run(kind, func(t *testing.T) {
					var changed proof.Receipt
					if err := json.Unmarshal(raw, &changed); err != nil {
						t.Fatal(err)
					}
					e := expect
					switch kind {
					case "action":
						changed.Lifecycle.Input.Remediation.Actor = "other"
					case "principal-sidecar", "tool-sidecar", "decision-sidecar", "approval-sidecar", "intent-sidecar":
						var action map[string]any
						if err := json.Unmarshal(request.RemediationData, &action); err != nil {
							t.Fatal(err)
						}
						field := map[string]string{"principal-sidecar": "Principal", "tool-sidecar": "Request", "decision-sidecar": "Decision", "approval-sidecar": "Reviewer", "intent-sidecar": "Request"}[kind]
						action[field] = "tampered"
						data, _ := json.Marshal(action)
						if proof.VerifyEvidenceSet(&changed, data, sidecars, measurement) == nil {
							t.Fatal("tampered sidecar hash accepted")
						}
						return
					case "result":
						changed.Lifecycle.Input.Evidence[0].Digest[0] ^= 1
					case "journal":
						changed.Lifecycle.Input.Evidence[2].Digest[0] ^= 1
					case "verification":
						changed.Lifecycle.Verification.VerifierID = "other"
					case "timestamp":
						changed.Lifecycle.Verification.Evidence.CollectedAt++
					case "hash":
						changed.Lifecycle.Verification.Evidence.Digest[0] ^= 1
					case "key":
						e.SigningKey = make([]byte, ed25519.PublicKeySize)
					case "scope":
						e.RecordID = "proof:other"
					case "incorrect-check":
						changed.Lifecycle.Verification.Checks[1].ActualDigest[0] ^= 1
					}
					data, err := proof.Encode(&changed)
					if err != nil {
						t.Fatal(err)
					}
					if _, err := proof.VerifyOffline(data, e); err == nil {
						t.Fatal("tampered receipt accepted")
					}
				})
			}
			t.Logf("RT004_RECEIPT %s", raw)
			encoded, _ := json.Marshal(expect)
			t.Logf("RT004_EXPECTATIONS %s", encoded)
			t.Logf("RT004_MEASUREMENT %s", measurement.Data)
			bundle, _ := json.Marshal(struct {
				Action       []byte
				Evidence     []proof.EvidenceInput
				Verification proof.EvidenceInput
			}{request.RemediationData, sidecars, measurement})
			t.Logf("RT004_SIDECARS %s", bundle)
		})
	}
}

func TestLocalProofRejectsIncorrectAndIncompleteResult(t *testing.T) {
	f, r, journal, policy := runLocalProof(t, false)
	original := *f.h.result
	for _, kind := range []string{"missing-artifact", "wrong-artifact", "oversized-artifact", "missing-journal", "truncated-journal", "extra-journal", "wrong-journal-tenant", "wrong-command", "journal-false-allow", "journal-input-hash", "journal-time", "wrong-expected-input", "empty-policy", "self-verifier", "principal-verifier", "reviewer-verifier", "failed-result", "successful-but-incorrect", "coherent-incorrect-result", "wrong-tenant", "cancelled-context", "disabled-anchor"} {
		t.Run(kind, func(t *testing.T) {
			copyResult := original
			copyResult.Commands = append([]execution.CommandResult(nil), original.Commands...)
			f.h.result = &copyResult
			artifact := bytes.Clone(r.Artifacts[0].Data)
			log := bytes.Clone(journal)
			p := policy
			finding := localFinding()
			ctx := context.Background()
			a := localProofAnchor(t)
			switch kind {
			case "missing-artifact":
				artifact = nil
			case "wrong-artifact":
				artifact[0] ^= 1
			case "oversized-artifact":
				artifact = make([]byte, 129)
			case "missing-journal":
				log = nil
			case "truncated-journal":
				log = log[:len(log)/2]
			case "extra-journal":
				log = append(log, log...)
			case "wrong-journal-tenant":
				log = bytes.Replace(log, []byte(`"tenant_id":1`), []byte(`"tenant_id":2`), 1)
			case "wrong-command":
				log = bytes.Replace(log, []byte(`"sha256sum"`), []byte(`"another"`), 1)
			case "journal-false-allow":
				log = bytes.Replace(log, []byte(`"Outcome":"allow"`), []byte(`"Outcome":"deny"`), 1)
			case "journal-input-hash":
				log = bytes.Replace(log, []byte(`"input_hashes":{"fixture.txt":"`), []byte(`"input_hashes":{"fixture.txt":"bad`), 1)
			case "journal-time":
				log = bytes.Replace(log, []byte(`"at":"2`), []byte(`"at":"1`), 1)
			case "wrong-expected-input":
				p.InputSHA256 = sha256.Sum256([]byte("different intended input"))
			case "empty-policy":
				p = LocalProofPolicy{}
			case "self-verifier":
				p.VerifierID = f.s.f.Subject
			case "principal-verifier":
				p.VerifierID = f.s.f.Principal
			case "reviewer-verifier":
				p.VerifierID = f.s.f.Reviewer
			case "failed-result":
				f.h.result.Status = "failed"
			case "successful-but-incorrect":
				f.h.result.Commands[0].Stdout = "wrong but exit zero"
			case "coherent-incorrect-result":
				artifact = []byte("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  fixture.txt\n")
				f.h.result.Commands[0].Stdout = string(artifact)
				f.h.result.Validation = append([]execution.ValidationResult(nil), original.Validation...)
				f.h.result.Validation[0].Stdout = string(artifact)
				f.h.result.Artifacts = append([]execution.Artifact(nil), original.Artifacts...)
				digest := sha256.Sum256(artifact)
				f.h.result.Artifacts[0].SHA256 = fmt.Sprintf("%x", digest)
				f.h.result.Artifacts[0].Size = len(artifact)
				lines := bytes.Split(bytes.TrimSuffix(log, []byte("\n")), []byte("\n"))
				for _, i := range []int{8, 12, 13, 16} {
					var event map[string]json.RawMessage
					if err := json.Unmarshal(lines[i], &event); err != nil {
						t.Fatal(err)
					}
					var data any
					switch i {
					case 8:
						data = f.h.result.Commands[0]
					case 12:
						data = f.h.result.Validation[0].CommandResult
					case 13:
						data = f.h.result.Artifacts[0]
					case 16:
						data = f.h.result
					}
					encoded, _ := json.Marshal(data)
					// Preserve original field order; replace only the data value.
					lines[i] = bytes.Replace(lines[i], event["data"], encoded, 1)
				}
				log = append(bytes.Join(lines, []byte("\n")), '\n')
			case "wrong-tenant":
				finding.TenantID++
			case "cancelled-context":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "disabled-anchor":
				a = localDisabledAnchor{a}
			}
			receipt, evidence, err := f.h.CreateProof(ctx, finding, a, p, artifact, log)
			if err == nil || receipt != nil || len(evidence.Data) != 0 {
				t.Fatal("unverified result received receipt", err)
			}
			if req, err := f.h.ProofRequest(finding); err == nil {
				if _, found, err := a.LookupHash(req.RecordID); err != nil || found {
					t.Fatal("rejection appended receipt", err)
				}
			}
		})
	}
	f.h.result = &original
}

func TestLocalProofConcurrentReadOnlyVerification(t *testing.T) {
	f, r, journal, policy := runLocalProof(t, true)
	a := localProofAnchor(t)
	var wg sync.WaitGroup
	successes := make(chan *proof.Receipt, 4)
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			receipt, _, err := f.h.CreateProof(context.Background(), localFinding(), a, policy, r.Artifacts[0].Data, journal)
			if err == nil {
				successes <- receipt
			}
			// Existing anchor uniqueness may refuse subsequent appends. It must never
			// race or change Authority, and at least one result is validated below.
			if err != nil && err.Error() != "local proof already anchored; retain original receipt" {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	close(successes)
	if len(successes) != 1 {
		t.Fatalf("issued %d receipts", len(successes))
	}
	receipt := <-successes
	request, err := f.h.ProofRequest(localFinding())
	if err != nil {
		t.Fatal(err)
	}
	if hash, found, err := a.LookupHash(request.RecordID); err != nil || !found || hash != sha256.Sum256(mustLocalJSON(t, receipt.Lifecycle)) {
		t.Fatal("no receipt", err)
	}
}

type localDisabledAnchor struct{ chain.Anchor }

func (localDisabledAnchor) Enabled() bool { return false }

func mustLocalJSON(t *testing.T, v any) []byte {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestLocalProofOfflineAfterReopen(t *testing.T) {
	f, result, journal, policy := runLocalProof(t, true)
	dir := t.TempDir()
	a, err := chain.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	request, err := f.h.ProofRequest(localFinding())
	if err != nil {
		t.Fatal(err)
	}
	receipt, measurement, err := f.h.CreateProof(context.Background(), localFinding(), a, policy, result.Artifacts[0].Data, journal)
	if err != nil {
		t.Fatal(err)
	}
	pin, err := a.(chain.ProofExporter).ExportProof(request.RecordID)
	if err != nil {
		t.Fatal(err)
	}
	expect := proof.Expectations{RecordID: request.RecordID, Finding: request.Remediation.Finding, VerifierID: policy.VerifierID, Checks: policy.Checks(), SigningKey: append(ed25519.PublicKey(nil), pin.Block.SignerPubKey[:]...)}
	raw, err := proof.Encode(receipt)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.(interface{ Close() error }).Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.s.db.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := proof.VerifyOffline(raw, expect); err != nil {
		t.Fatal(err)
	}
	if proof.VerifyEvidence(measurement) != nil {
		t.Fatal("measurement unavailable offline")
	}
	a, err = chain.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer a.(interface{ Close() error }).Close()
	adapter, err := proof.New(a, proof.TrustedVerifier{ID: policy.VerifierID, Checks: policy.Checks(), Verify: func(context.Context, proof.LifecycleInput, [32]byte) (proof.VerificationResult, error) {
		t.Error("export reran verification")
		return proof.VerificationResult{}, errors.New("must not rerun")
	}})
	if err != nil {
		t.Fatal(err)
	}
	exported, err := adapter.Export(receipt.Lifecycle)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := proof.Encode(exported)
	if err != nil || !bytes.Equal(raw, encoded) {
		t.Fatal("reopen changed receipt", err)
	}
}

func TestLocalProofUnexecutedActionRejected(t *testing.T) {
	f := setupLocal(t, true, nil)
	a := localProofAnchor(t)
	policy := LocalProofPolicy{VerifierID: "host-independent-go-sha256", InputSHA256: sha256.Sum256(f.s.task.Inputs["fixture.txt"])}
	if receipt, _, err := f.h.CreateProof(context.Background(), localFinding(), a, policy, []byte("claimed output"), []byte("claimed journal")); err == nil || receipt != nil {
		t.Fatal("unexecuted action signed")
	}
	if f.rec.count("command.started") != 0 {
		t.Fatal("verification dispatched a tool")
	}
}
