package cmd

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/chain"
	na "github.com/saintzeroday/zds-core/connector/networkassurance"
	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/pkg/assessment"
	"github.com/saintzeroday/zds-core/store"
)

func TestNetworkDriftCLI(t *testing.T) { networkDriftRoundtrip(t, false) }
func TestNetworkDriftCompiledCLI(t *testing.T) {
	if os.Getenv("ZDS_NETWORK_TEST_BINARY") == "" {
		t.Skip("set ZDS_NETWORK_TEST_BINARY to the compiled Core binary")
	}
	networkDriftRoundtrip(t, true)
}
func networkDriftRoundtrip(t *testing.T, compiled bool) {
	t.Helper()
	dbPath, reportPath, asset := networkCLIFixture(t)
	run := func(args ...string) ([]byte, error) {
		if !compiled {
			return networkExecute(args...)
		}
		c := exec.Command(os.Getenv("ZDS_NETWORK_TEST_BINARY"), append([]string{"network-assessment"}, args...)...)
		c.Dir = t.TempDir()
		return c.CombinedOutput()
	}
	raw, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatal(err)
	}
	r, err := na.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	// Small public configuration assertions, including a service-scoped control.
	r.Checks = []na.Check{
		{ID: "MGMT-SSH", Scope: "service:ssh:22", Title: "SSH management configuration", Status: "fail", Severity: "medium", Evidence: "public fixture: ssh v1 configured", Fingerprint: na.Hash([]byte("untrusted-ssh"))},
		{ID: "LOGGING", Scope: "device", Title: "Logging configuration", Status: "fail", Severity: "low", Evidence: "public fixture: logging disabled", Fingerprint: na.Hash([]byte("untrusted-log"))},
	}
	r.Guidance = nil
	r.Benchmark = nil
	save := func() {
		t.Helper()
		r.Coverage = na.Coverage{InputLines: 1, RecognizedLines: 1}
		for _, c := range r.Checks {
			switch c.Status {
			case "pass":
				r.Coverage.Passed++
			case "fail":
				r.Coverage.Failed++
			default:
				r.Coverage.NotAssessed++
			}
		}
		b, e := json.Marshal(r)
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(reportPath, b, 0600); e != nil {
			t.Fatal(e)
		}
	}
	save()
	imp := func(a int64) store.NetworkImportResult {
		t.Helper()
		b, e := run("import", "--db", dbPath, "--tenant", "1", "--asset", strconv.FormatInt(a, 10), "--file", reportPath)
		if e != nil {
			t.Fatalf("import %s %v", b, e)
		}
		var v store.NetworkImportResult
		if json.Unmarshal(b, &v) != nil {
			t.Fatal("decode import")
		}
		return v
	}
	first := imp(asset)
	again := imp(asset)
	if first.Duplicate || !again.Duplicate || first.ID != again.ID || !reflect.DeepEqual(first.FindingIDs, again.FindingIDs) {
		t.Fatal("idempotent import failed")
	}
	// Stable trusted resource identities across explicit selected inventories.
	db, e := store.Open(dbPath)
	if e != nil {
		t.Fatal(e)
	}
	second, e := db.InsertAsset(&model.Asset{TenantID: 1, Context: "internal", IPAddress: "192.0.2.9", Hostname: "second-public-fixture", FirstSeen: time.Now(), LastSeen: time.Now()})
	if e != nil {
		t.Fatal(e)
	}
	if e = db.Close(); e != nil {
		t.Fatal(e)
	}
	initialSecond := imp(second)
	r.Checks[0].Evidence = "public fixture: ssh v2 configured but control still fails"
	// Remove logging and add a new service control in the changed report.
	r.Checks = r.Checks[:1]
	r.Checks = append(r.Checks, na.Check{ID: "MGMT-TELNET", Scope: "service:telnet:23", Title: "Telnet service configuration", Status: "fail", Severity: "high", Evidence: "public fixture: telnet enabled", Fingerprint: na.Hash([]byte("untrusted-telnet"))})
	r.GeneratedAt = r.GeneratedAt.Add(time.Hour)
	save()
	changed := imp(asset)
	if changed.FindingIDs[0] != first.FindingIDs[0] || changed.ID == first.ID {
		t.Fatal("changed identity")
	}
	ledger := filepath.Join(t.TempDir(), "ledger")
	if e = os.Mkdir(ledger, 0700); e != nil {
		t.Fatal(e)
	}
	scope := strconv.FormatInt(asset, 10) + "," + strconv.FormatInt(second, 10)
	prove := func(before, after string, at int64) ([]byte, store.NetworkDriftProof) {
		t.Helper()
		b, e := run("prove", "--db", dbPath, "--tenant", "1", "--scope", scope, "--baseline-reports", before, "--reports", after, "--baseline-at", "100", "--observed-at", strconv.FormatInt(at, 10), "--ledger", ledger)
		if e != nil {
			t.Fatalf("prove %s %v", b, e)
		}
		var p store.NetworkDriftProof
		if json.Unmarshal(b, &p) != nil {
			t.Fatal("decode proof")
		}
		return bytes.TrimSuffix(b, []byte("\n")), p
	}
	id := func(n int64) string { return strconv.FormatInt(n, 10) }
	_, unchanged := prove(id(first.ID), id(first.ID), 150)
	for _, c := range unchanged.Drift.Changes {
		if c.Status != "unchanged" {
			t.Fatal("duplicate report drift")
		}
	}
	proofRaw, p := prove(id(first.ID), id(changed.ID)+","+id(initialSecond.ID), 200)
	if len(p.Baseline.Assets) != 1 || len(p.Current.Assets) != 2 {
		t.Fatal("asset inventory")
	}
	statuses := map[string]int{}
	for _, c := range p.Drift.Changes {
		statuses[c.Kind+":"+c.Status]++
	}
	if statuses["asset:added"] != 1 || statuses["asset:changed"] != 1 || statuses["finding:changed"] != 1 || statuses["finding:no_longer_observed"] != 1 || statuses["finding:added"] != 3 {
		t.Fatalf("drift %v", statuses)
	}
	repeat, _ := prove(id(first.ID), id(changed.ID)+","+id(initialSecond.ID), 200)
	if !bytes.Equal(proofRaw, repeat) {
		t.Fatal("retry changed deterministic receipt")
	}
	reordered, _ := prove(id(first.ID), id(initialSecond.ID)+","+id(changed.ID), 200)
	// Transport report order is canonical too, not merely the signed document.
	if !bytes.Equal(proofRaw, reordered) {
		t.Fatal("report order changed proof")
	}
	_, removed := prove(id(changed.ID)+","+id(initialSecond.ID), "", 300)
	count := 0
	for _, c := range removed.Drift.Changes {
		if c.Status == "no_longer_observed" {
			count++
		}
	}
	if count != 6 {
		t.Fatalf("removed inventory = %d", count)
	}
	// Pin public key using the separately opened trusted ledger, never the receipt.
	a, e := chain.Open(ledger)
	if e != nil {
		t.Fatal(e)
	}
	evidence, e := assessment.ObservationBytes(p.Baseline, &p.Current)
	if e != nil {
		t.Fatal(e)
	}
	pinned, e := a.(chain.ProofExporter).ExportProof("assessment:" + na.Hash(evidence))
	if e != nil {
		t.Fatal(e)
	}
	if e = a.(interface{ Close() error }).Close(); e != nil {
		t.Fatal(e)
	}
	key := hex.EncodeToString(pinned.Block.SignerPubKey[:])
	proofFile := filepath.Join(t.TempDir(), "proof.json")
	if e = os.WriteFile(proofFile, proofRaw, 0600); e != nil {
		t.Fatal(e)
	}
	verifyArgs := []string{"verify", "--tenant", "1", "--scope", scope, "--file", proofFile, "--baseline", p.Drift.BaselineID, "--snapshot", p.Drift.SnapshotID, "--key", key}
	// DB and ledger are unavailable at the offline consumer.
	if e = os.Rename(dbPath, dbPath+".offline"); e != nil {
		t.Fatal(e)
	}
	if e = os.Rename(ledger, ledger+".offline"); e != nil {
		t.Fatal(e)
	}
	out, e := run(verifyArgs...)
	if e != nil || !bytes.Contains(out, []byte(`"verified":true`)) {
		t.Fatalf("offline verify %s %v", out, e)
	}
	for _, attack := range []string{"report", "hash", "finding-id", "snapshot", "drift", "signature", "tenant", "scope", "key", "baseline", "extra-field", "trailing-data"} {
		t.Run(attack, func(t *testing.T) {
			var bad store.NetworkDriftProof
			if json.Unmarshal(proofRaw, &bad) != nil {
				t.Fatal("decode")
			}
			args := append([]string(nil), verifyArgs...)
			set := func(flag, value string) {
				for i := range args {
					if args[i] == flag {
						args[i+1] = value
						return
					}
				}
			}
			switch attack {
			case "report":
				bad.CurrentReports[0].Data[0] ^= 1
			case "hash":
				bad.CurrentReports[0].SHA256 = na.Hash([]byte("other"))
			case "finding-id":
				bad.CurrentReports[0].FindingIDs[0]++
			case "snapshot":
				bad.Current.Assets[0].OSFamily = "changed"
			case "drift":
				bad.Drift.Changes[0].Status = "remediated"
			case "signature":
				bad.Receipt.Block.Signature[0] ^= 1
			case "tenant":
				set("--tenant", "2")
			case "scope":
				set("--scope", id(asset))
			case "key":
				set("--key", hex.EncodeToString(make([]byte, 32)))
			case "baseline":
				set("--baseline", na.Hash([]byte("wrong")))
			}
			b, _ := json.Marshal(bad)
			if attack == "extra-field" {
				b = append(b[:len(b)-1], []byte(`,"unexpected":true}`)...)
			}
			if attack == "trailing-data" {
				b = append(b, []byte(" {}")...)
			}
			if e = os.WriteFile(proofFile, b, 0600); e != nil {
				t.Fatal(e)
			}
			if out, e := run(args...); e == nil {
				t.Fatalf("attack accepted %s", out)
			}
		})
	}
	t.Logf("REC006_PROOF %s", proofRaw)
	t.Logf("REC006_PINS tenant=1 scope=%s baseline=%s snapshot=%s key=%s", scope, p.Drift.BaselineID, p.Drift.SnapshotID, key)
}
