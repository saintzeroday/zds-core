package cmd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestCurrentCompletionContract(t *testing.T) {
	makeFixture := func() (string, string) {
		root := t.TempDir()
		if err := os.Chmod(root, 0700); err != nil {
			t.Fatal(err)
		}
		if _, err := runLocalRuntimeScenario(context.Background(), root, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(filepath.Join(root, "scenario.json"))
		if err != nil {
			t.Fatal(err)
		}
		pin := sha256.Sum256(raw)
		return root, hex.EncodeToString(pin[:])
	}
	current, pin := makeFixture()
	old, _ := makeFixture()
	scenario := filepath.Join(current, "scenario.json")
	pins := filepath.Join(current, "trusted-pins.json")
	invoke := func(args ...string) (string, error) {
		cmd := newLocalRuntimeVerifyCommand()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetArgs(args)
		err := cmd.Execute()
		return out.String(), err
	}
	legacy, err := invoke("--scenario", scenario, "--pins", pins)
	if err != nil || legacy != "{\"production_ready\":false,\"scope\":\"disposable_local_configuration\",\"verified\":true}\n" {
		t.Fatalf("legacy output: %q %v", legacy, err)
	}
	args := []string{"--scenario", scenario, "--pins", pins, "--completion-for", pin}
	first, err := invoke(args...)
	if err != nil {
		t.Fatal(err)
	}
	second, err := invoke(args...)
	if err != nil || second != first {
		t.Fatal("offline replay changed verdict")
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(first), &got); err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]any{"scope": "disposable_local_configuration", "version": 1.0, "execution": "completed", "evidence_verification": "verified", "consumer_acceptance": "not_asserted", "authorization": "no_grant", "evidence_sha256": pin, "tenant_id": 1.0} {
		if got[key] != want {
			t.Fatalf("%s: got %v want %v", key, got[key], want)
		}
	}
	pinBytes, err := os.ReadFile(pins)
	if err != nil {
		t.Fatal(err)
	}
	var expected localScenarioPins
	if err := json.Unmarshal(pinBytes, &expected); err != nil {
		t.Fatal(err)
	}
	if got["subject_id"] != expected.Remediation.RecordID || got["verifier_id"] != expected.Remediation.VerifierID || got["graph_admission_sha256"] != expected.GraphAdmissionSHA256 || got["oracle_version"] != expected.Version {
		t.Fatal("lost trusted bindings")
	}
	write := func(name string, raw []byte) string {
		path := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	raw, err := os.ReadFile(scenario)
	if err != nil {
		t.Fatal(err)
	}
	ambiguous := append([]byte(`{"writes":0,`), raw[1:]...)
	badSigner := expected
	badSigner.Remediation.SigningKey = make([]byte, 32)
	badPins, err := json.Marshal(badSigner)
	if err != nil {
		t.Fatal(err)
	}
	// Even a matching document digest cannot make contradictory execution evidence pass.
	contradiction := bytes.Replace(raw, []byte(`"replay_denied":true`), []byte(`"replay_denied":false`), 1)
	contradictoryPins := expected
	contradictoryPins.ScenarioSHA256 = sha256.Sum256(contradiction)
	pinnedContradiction, err := json.Marshal(contradictoryPins)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, scenario, pins, key string }{
		{"missing", filepath.Join(current, "absent"), pins, pin}, {"corrupt", write("corrupt", raw[:len(raw)/2]), pins, pin},
		{"stale-pair", filepath.Join(old, "scenario.json"), filepath.Join(old, "trusted-pins.json"), pin},
		{"substituted-pins", scenario, filepath.Join(old, "trusted-pins.json"), pin},
		{"untrusted-signer", scenario, write("signer", badPins), pin},
		{"contradiction", write("wrong", contradiction), write("wrong-pins", pinnedContradiction), hex.EncodeToString(contradictoryPins.ScenarioSHA256[:])},
		{"empty-selector", scenario, pins, ""}, {"duplicate-field", write("duplicate", ambiguous), pins, pin},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := invoke("--scenario", tc.scenario, "--pins", tc.pins, "--completion-for", tc.key)
			if err == nil || out != "" {
				t.Fatalf("expected rejection with no completion: %v %q", err, out)
			}
		})
	}
	if out, err := invoke("--scenario", write("duplicate", ambiguous), "--pins", pins); err == nil || out != "" {
		t.Fatal("ambiguous legacy evidence accepted")
	}
}
