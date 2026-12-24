package cmd

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/chain"
	"github.com/saintzeroday/zds-core/pkg/operator"
)

func operatorCLI(t *testing.T, binary string, args ...string) ([]byte, error) {
	t.Helper()
	if binary != "" {
		c := exec.Command(binary, append([]string{"operator"}, args...)...)
		return c.CombinedOutput()
	}
	c := newOperatorCommand()
	c.SetArgs(args)
	var out bytes.Buffer
	c.SetOut(&out)
	c.SetErr(&out)
	err := c.Execute()
	return out.Bytes(), err
}

func operatorCLIFlow(t *testing.T, binary string) {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	task := "compiled-public-diagnostic"
	base := []string{"--workspace", root, "--tenant", "1", "--task", task, "--not-before", now.Add(-time.Minute).Format(time.RFC3339Nano), "--expires-at", now.Add(time.Hour).Format(time.RFC3339Nano), "--allow=true"}
	call := func(name string, extra ...string) ([]byte, error) {
		args := append([]string{name}, base...)
		args = append(args, extra...)
		return operatorCLI(t, binary, args...)
	}
	var v operator.DiagnosticView
	decode := func(raw []byte, err error) {
		t.Helper()
		if err != nil || json.Unmarshal(raw, &v) != nil {
			t.Fatalf("CLI failed %v %.1000s", err, raw)
		}
	}
	decode(call("start"))
	if v.Status != "paused" || v.Receipt != nil {
		t.Fatal("start did not pause")
	}
	id := strconv.FormatInt(v.ExecutionID, 10)
	if out, err := call("approve", "--execution", id, "--actor", "wrong", "--approval-expires", now.Add(time.Minute).Format(time.RFC3339Nano)); err == nil {
		t.Fatalf("wrong actor accepted %s", out)
	}
	decode(call("status", "--execution", id))
	if v.Status != "paused" {
		t.Fatal("wrong actor changed state")
	}
	decode(call("approve", "--execution", id, "--actor", "local-reviewer", "--approval-expires", now.Add(time.Minute).Format(time.RFC3339Nano)))
	if v.Status != "running" || v.Receipt != nil {
		t.Fatal("approval dispatched")
	}
	decode(call("resume", "--execution", id))
	if v.Status != "completed" || v.Receipt == nil {
		t.Fatal("no receipt")
	}
	raw, err := json.Marshal(v.Receipt)
	if err != nil {
		t.Fatal(err)
	}
	before := bytes.Clone(raw)
	decode(call("status", "--execution", id))
	after, _ := json.Marshal(v.Receipt)
	if !bytes.Equal(before, after) {
		t.Fatal("status changed receipt")
	}
	if _, err := call("resume", "--execution", id); err == nil {
		t.Fatal("replay succeeded")
	}
	// Pin through the separately opened trusted local ledger, never receipt input.
	a, err := chain.Open(filepath.Join(root, "ledger"))
	if err != nil {
		t.Fatal(err)
	}
	proof, err := a.(chain.ProofExporter).ExportProof(fmt.Sprintf("operator:1:%x", sha256.Sum256([]byte(task))))
	if err != nil {
		t.Fatal(err)
	}
	key := hex.EncodeToString(proof.Block.SignerPubKey[:])
	if err = a.(interface{ Close() error }).Close(); err != nil {
		t.Fatal(err)
	}
	public := t.TempDir()
	receiptFile := filepath.Join(public, "receipt.json")
	if err = os.WriteFile(receiptFile, raw, 0600); err != nil {
		t.Fatal(err)
	}
	// No execution database/ledger is available at the original path offline.
	if err = os.Rename(root, root+"-offline"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(root + "-offline") })
	verify := []string{"verify", "--receipt", receiptFile, "--tenant", "1", "--task", task, "--key", key}
	out, err := operatorCLI(t, binary, verify...)
	if err != nil || !bytes.Contains(out, []byte(`"verified":true`)) || !bytes.Contains(out, []byte(`"remediation_verified":false`)) {
		t.Fatalf("offline failed %v %s", err, out)
	}
	var changed operator.DiagnosticReceipt
	if err = json.Unmarshal(raw, &changed); err != nil {
		t.Fatal(err)
	}
	changed.Evidence.Artifact[0] ^= 1
	bad, _ := json.Marshal(changed)
	if err = os.WriteFile(receiptFile, bad, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = operatorCLI(t, binary, verify...); err == nil {
		t.Fatal("tampered artifact accepted")
	}
	if err = os.WriteFile(receiptFile, raw, 0600); err != nil {
		t.Fatal(err)
	}
	verify[len(verify)-1] = hex.EncodeToString(make([]byte, 32))
	if _, err = operatorCLI(t, binary, verify...); err == nil {
		t.Fatal("untrusted key accepted")
	}
	if binary != "" {
		t.Logf("OPERATOR_RECEIPT %s", raw)
		t.Logf("OPERATOR_PIN tenant=1 task=%s key=%s", task, key)
	}
}

func TestOperatorLocalCLI(t *testing.T) { operatorCLIFlow(t, "") }
func TestOperatorCompiledDiagnostic(t *testing.T) {
	binary := os.Getenv("ZDS_OPERATOR_TEST_BINARY")
	if binary == "" {
		t.Skip("compiled binary supplied by isolated runtime check")
	}
	operatorCLIFlow(t, binary)
}
func TestOperatorCLIRequiresExplicitPrivateWorkspace(t *testing.T) {
	if _, err := operatorCLI(t, "", "start"); err == nil {
		t.Fatal("implicit default state accepted")
	}
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "owner-file"), []byte("preserve"), 0600); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	args := []string{"start", "--workspace", root, "--tenant", "1", "--task", "denied", "--not-before", now.Add(-time.Minute).Format(time.RFC3339), "--expires-at", now.Add(time.Hour).Format(time.RFC3339), "--allow=true"}
	if _, err := operatorCLI(t, "", args...); err == nil {
		t.Fatal("nonempty workspace accepted")
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 1 {
		t.Fatal("workspace mutated", entries, err)
	}
}
