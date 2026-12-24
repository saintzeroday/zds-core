package cmd

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/pkg/operator"
)

func TestLocalRuntimeScenario(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	result, err := runLocalRuntimeScenario(context.Background(), root, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	if result.Writes != 1 || !result.ReplayDenied || result.FinalFindingState != model.StateRemediated || len(result.Baseline.Snapshot.Findings) != 0 || len(result.Changed.Snapshot.Findings) != 1 || len(result.Final.Snapshot.Findings) != 0 {
		t.Fatalf("unexpected scenario outcome: writes=%d state=%s", result.Writes, result.FinalFindingState)
	}
	if err := operator.VerifyLocalRemediationBundle(result.Remediation, result.Remediation.Expectations); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(root, "scenario.json"))
	if err != nil {
		t.Fatal(err)
	}
	var retained localScenarioResult
	if err = json.Unmarshal(raw, &retained); err != nil {
		t.Fatal(err)
	}
	pins := localPins(result)
	if err := verifyLocalScenario(&retained, pins); err != nil {
		t.Fatal(err)
	}
	tampered := retained
	tampered.GraphAdmissionSHA256 = "0000000000000000000000000000000000000000000000000000000000000000"
	if verifyLocalScenario(&tampered, pins) == nil {
		t.Fatal("swapped graph admission accepted")
	}
	wrongPins := localPins(result)
	wrongPins.Remediation.SigningKey = make([]byte, 32)
	if verifyLocalScenario(result, wrongPins) == nil {
		t.Fatal("untrusted signing key accepted")
	}
	if retained.FinalFindingState != model.StateRemediated {
		t.Fatal("retained outcome mismatch")
	}
	// Reusing a populated workspace must never rerun a real mutation.
	if _, err := runLocalRuntimeScenario(context.Background(), root, ""); err == nil {
		t.Fatal("populated workspace accepted")
	}
}

func TestLocalRuntimeGraphDenialBeforeWorkspaceMutation(t *testing.T) {
	for _, raw := range []string{`{"disposition":"DENY","capability":"ZDS Core","owners":[]}`, `{"disposition":"ALLOW","capability":"ZDS Core","owners":[{"task":"other"}]}`, `{"disposition":"ALLOW","capability":"ZDS Core","owners":[]}`} {
		t.Run(raw, func(t *testing.T) {
			root := t.TempDir()
			admission := filepath.Join(t.TempDir(), "admission.json")
			if err := os.WriteFile(admission, []byte(raw), 0600); err != nil {
				t.Fatal(err)
			}
			c := newLocalRuntimeCommand()
			sum := sha256.Sum256([]byte(raw))
			if raw == `{"disposition":"ALLOW","capability":"ZDS Core","owners":[]}` {
				sum = [32]byte{}
			}
			c.SetArgs([]string{"--workspace", root, "--graph-admission", admission, "--graph-sha256", hex.EncodeToString(sum[:])})
			if err := c.Execute(); err == nil {
				t.Fatal("untrusted Graph admitted")
			}
			entries, err := os.ReadDir(root)
			if err != nil || len(entries) != 0 {
				t.Fatal("denial mutated workspace")
			}
		})
	}
}
