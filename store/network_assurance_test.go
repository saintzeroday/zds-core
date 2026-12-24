package store

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"

	na "github.com/saintzeroday/zds-core/connector/networkassurance"
	"github.com/saintzeroday/zds-core/model"
)

func networkBytes(t *testing.T) []byte {
	t.Helper()
	b, e := os.ReadFile("../connector/networkassurance/testdata/ios-report.json")
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func networkDB(t *testing.T) (*DB, string, int64) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "core.db")
	db := openSynthetic(t, path)
	return db, path, networkAsset(t, db, 1, "192.0.2.1")
}
func networkAsset(t *testing.T, db *DB, tenant int64, ip string) int64 {
	t.Helper()
	id, e := db.InsertAsset(&model.Asset{TenantID: tenant, Context: "internal", IPAddress: ip, Hostname: "synthetic", FirstSeen: time.Now(), LastSeen: time.Now()})
	if e != nil {
		t.Fatal(e)
	}
	return id
}
func networkImport(t *testing.T, db *DB, tenant, asset int64, b []byte) *NetworkImportResult {
	t.Helper()
	r, e := db.ImportNetworkAssessment(tenant, asset, b)
	if e != nil {
		t.Fatal(e)
	}
	return r
}
func networkMutate(t *testing.T, b []byte, fn func(*na.Report)) []byte {
	t.Helper()
	r, e := na.Parse(b)
	if e != nil {
		t.Fatal(e)
	}
	fn(r)
	out, e := json.Marshal(r)
	if e != nil {
		t.Fatal(e)
	}
	return out
}
func TestNetworkAssessmentRoundtripAndScope(t *testing.T) {
	db, path, asset := networkDB(t)
	b := networkBytes(t)
	if _, e := db.conn.Exec(`INSERT INTO tenants(id,name,slug) VALUES(2,'synthetic two','synthetic-two')`); e != nil {
		t.Fatal(e)
	}
	asset2 := networkAsset(t, db, 2, "192.0.2.2")
	asset3 := networkAsset(t, db, 1, "192.0.2.3")
	first := networkImport(t, db, 1, asset, b)
	second := networkImport(t, db, 2, asset2, b)
	third := networkImport(t, db, 1, asset3, b)
	if first.ID == second.ID || first.ID == third.ID || len(first.FindingIDs) != 4 {
		t.Fatal("scope/finding count mismatch")
	}
	retry := networkImport(t, db, 1, asset, b)
	if !retry.Duplicate || !reflect.DeepEqual(retry.FindingIDs, first.FindingIDs) || retry.ID != first.ID {
		t.Fatal("retry changed identity")
	}
	for _, scope := range [][2]int64{{2, asset}, {1, asset2}, {1, 9999}, {0, asset}, {1, 0}} {
		if r, e := db.ImportNetworkAssessment(scope[0], scope[1], b); e == nil || r != nil {
			t.Fatal("invalid scope accepted")
		}
	}
	if got, e := db.GetNetworkAssessment(first.ID, 2); e != nil || got != nil {
		t.Fatal("cross tenant read")
	}
	if e := db.Close(); e != nil {
		t.Fatal(e)
	}
	db = openSynthetic(t, path)
	saved, e := db.GetNetworkAssessment(first.ID, 1)
	if e != nil {
		t.Fatal(e)
	}
	if !bytes.Equal(saved.Envelope, b) || saved.ReportSHA256 != na.Hash(b) || saved.Engine != na.Engine || saved.Provenance != networkProvenance || !reflect.DeepEqual(saved.FindingIDs, first.FindingIDs) {
		t.Fatal("durable envelope mismatch")
	}
	r, e := na.Parse(saved.Envelope)
	if e != nil || r.Guidance == nil || r.Coverage.NotAssessed != 9 {
		t.Fatal("coverage lost")
	}
	for _, id := range first.FindingIDs {
		f, e := db.GetFinding(id, 1)
		if e != nil || f == nil || f.AssetID != asset || f.Category != "network_configuration" {
			t.Fatal("finding mismatch")
		}
	}
}
func TestNetworkAssessmentEmptyUnknownAndLifecycle(t *testing.T) {
	db, _, asset := networkDB(t)
	b := networkBytes(t)
	first := networkImport(t, db, 1, asset, b)
	for _, id := range first.FindingIDs {
		if e := db.UpdateFindingState(id, model.StateRiskAccepted); e != nil {
			t.Fatal(e)
		}
	}
	unknown := networkMutate(t, b, func(r *na.Report) {
		r.Guidance = nil
		for i := range r.Checks {
			r.Checks[i].Status = "not_assessed"
		}
		r.Coverage.Passed = 0
		r.Coverage.Failed = 0
		r.Coverage.NotAssessed = len(r.Checks)
	})
	pass := networkMutate(t, b, func(r *na.Report) {
		r.Guidance = nil
		for i := range r.Checks {
			r.Checks[i].Status = "pass"
			r.Checks[i].Evaluation = "automated_configuration"
		}
		r.Coverage.Passed = len(r.Checks)
		r.Coverage.Failed = 0
		r.Coverage.NotAssessed = 0
	})
	empty := networkMutate(t, b, func(r *na.Report) {
		r.Guidance = nil
		r.Checks = []na.Check{}
		r.Coverage.Passed = 0
		r.Coverage.Failed = 0
		r.Coverage.NotAssessed = 0
	})
	for _, in := range [][]byte{unknown, pass, empty} {
		got := networkImport(t, db, 1, asset, in)
		if len(got.FindingIDs) != 0 {
			t.Fatal("evidence became finding")
		}
		saved, e := db.GetNetworkAssessment(got.ID, 1)
		if e != nil || !bytes.Equal(saved.Envelope, in) {
			t.Fatal("zero finding report lost")
		}
	}
	changed := networkMutate(t, b, func(r *na.Report) {
		r.Limitations = append(r.Limitations, "Later synthetic assertion; no remediation verification.")
	})
	again := networkImport(t, db, 1, asset, changed)
	if again.Duplicate || !reflect.DeepEqual(again.FindingIDs, first.FindingIDs) {
		t.Fatal("changed full envelope lost or findings duplicated")
	}
	for _, id := range first.FindingIDs {
		f, e := db.GetFinding(id, 1)
		if e != nil || f.State != model.StateRiskAccepted {
			t.Fatal("lifecycle overwritten")
		}
	}
	scoped := networkMutate(t, b, func(r *na.Report) {
		for i := range r.Checks {
			r.Checks[i].Scope += "-other"
		}
	})
	other := networkImport(t, db, 1, asset, scoped)
	if other.FindingIDs[0] == first.FindingIDs[0] {
		t.Fatal("scope collision")
	}
}
func TestNetworkAssessmentConcurrentHandles(t *testing.T) {
	db, path, asset := networkDB(t)
	db2 := openSynthetic(t, path)
	b := networkBytes(t)
	var wg sync.WaitGroup
	results := make(chan *NetworkImportResult, 16)
	errs := make(chan error, 16)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			handle := db
			if i%2 == 1 {
				handle = db2
			}
			r, e := handle.ImportNetworkAssessment(1, asset, b)
			results <- r
			errs <- e
		}(i)
	}
	wg.Wait()
	close(results)
	close(errs)
	for e := range errs {
		if e != nil {
			t.Fatal(e)
		}
	}
	var id int64
	fresh := 0
	for r := range results {
		if id != 0 && r.ID != id {
			t.Fatal("duplicate assessment")
		}
		id = r.ID
		if !r.Duplicate {
			fresh++
		}
	}
	if fresh != 1 || scalarSynthetic(t, db, `SELECT count(*) FROM findings`) != 4 || scalarSynthetic(t, db, `SELECT count(*) FROM network_assessments`) != 1 {
		t.Fatal("concurrent duplicate")
	}
	// Different envelopes for the same checks must both survive and reuse findings.
	b2 := networkMutate(t, b, func(r *na.Report) { r.Limitations = append(r.Limitations, "independent synthetic report") })
	var r1, r2 *NetworkImportResult
	var e1, e2 error
	wg.Add(2)
	go func() { defer wg.Done(); r1, e1 = db.ImportNetworkAssessment(1, asset, append(bytes.Clone(b), ' ')) }()
	go func() { defer wg.Done(); r2, e2 = db2.ImportNetworkAssessment(1, asset, b2) }()
	wg.Wait()
	if e1 != nil || e2 != nil || r1.ID == r2.ID || !reflect.DeepEqual(r1.FindingIDs, r2.FindingIDs) || scalarSynthetic(t, db, `SELECT count(*) FROM findings`) != 4 {
		t.Fatalf("conflicting concurrent reports: %v %v", e1, e2)
	}
}
func TestNetworkAssessmentRollbackFaults(t *testing.T) {
	for _, phase := range []string{"envelope", "mid_finding", "link", "commit"} {
		t.Run(phase, func(t *testing.T) {
			db, _, asset := networkDB(t)
			b := networkBytes(t)
			// Include a preexisting finding update before later inserted findings fail.
			report, e := na.Parse(b)
			if e != nil {
				t.Fatal(e)
			}
			f := na.Findings(report, 1, asset)[0]
			f.Evidence = "prior evidence"
			fid, e := db.InsertFinding(&f)
			if e != nil {
				t.Fatal(e)
			}
			before, e := db.GetFinding(fid, 1)
			if e != nil {
				t.Fatal(e)
			}
			fault := map[string]string{
				"envelope":    `CREATE TRIGGER fault BEFORE INSERT ON network_assessments BEGIN SELECT RAISE(ABORT,'injected envelope'); END`,
				"mid_finding": `CREATE TRIGGER fault BEFORE INSERT ON findings WHEN (SELECT count(*) FROM findings)>1 BEGIN SELECT RAISE(ABORT,'injected finding'); END`,
				"link":        `CREATE TRIGGER fault BEFORE UPDATE ON network_assessments BEGIN SELECT RAISE(ABORT,'injected linkage'); END`,
				"commit":      `CREATE TABLE deferred_fault(id INTEGER REFERENCES tenants(id) DEFERRABLE INITIALLY DEFERRED); CREATE TRIGGER fault AFTER INSERT ON network_assessments BEGIN INSERT INTO deferred_fault VALUES(99999); END`,
			}[phase]
			if _, e = db.conn.Exec(fault); e != nil {
				t.Fatal(e)
			}
			got, e := db.ImportNetworkAssessment(1, asset, b)
			if e == nil || got != nil {
				t.Fatal("failure published a result")
			}
			after, e := db.GetFinding(fid, 1)
			if e != nil || !reflect.DeepEqual(before, after) {
				t.Fatalf("update leaked: %v", e)
			}
			if scalarSynthetic(t, db, `SELECT count(*) FROM network_assessments`) != 0 || scalarSynthetic(t, db, `SELECT count(*) FROM findings`) != 1 {
				t.Fatal("partial transaction leaked")
			}
			if phase == "commit" && scalarSynthetic(t, db, `SELECT count(*) FROM deferred_fault`) != 0 {
				t.Fatal("commit failure did not rollback")
			}
			if _, e = db.conn.Exec(`DROP TRIGGER fault`); e != nil {
				t.Fatal(e)
			}
			networkImport(t, db, 1, asset, b)
		})
	}
}
func TestNetworkAssessmentAmbiguousHistory(t *testing.T) {
	for _, conflict := range []bool{false, true} {
		t.Run(fmt.Sprint(conflict), func(t *testing.T) {
			db, _, asset := networkDB(t)
			b := networkBytes(t)
			r, e := na.Parse(b)
			if e != nil {
				t.Fatal(e)
			}
			f := na.Findings(r, 1, asset)[0]
			if conflict {
				f.AssetID = networkAsset(t, db, 1, "192.0.2.99")
			}
			if _, e = db.InsertFinding(&f); e != nil {
				t.Fatal(e)
			}
			if !conflict {
				if _, e = db.InsertFinding(&f); e != nil {
					t.Fatal(e)
				}
			}
			if got, e := db.ImportNetworkAssessment(1, asset, b); e == nil || got != nil {
				t.Fatal("ambiguous identity accepted")
			}
			if scalarSynthetic(t, db, `SELECT count(*) FROM network_assessments`) != 0 {
				t.Fatal("envelope leaked")
			}
		})
	}
}
func TestNetworkAssessmentMigration39(t *testing.T) {
	for _, prior := range []int{0, 38} {
		t.Run(fmt.Sprint(prior), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "prior.db")
			var before map[string]string
			if prior == 38 {
				db := priorCoexistenceDB(t, path, 38)
				if _, e := db.conn.Exec(migrationV37); e != nil {
					t.Fatal(e)
				}
				if _, e := db.conn.Exec(`INSERT INTO schema_migrations(version) VALUES(37)`); e != nil {
					t.Fatal(e)
				}
				insertCoexistenceGraphs(t, db)
				coexistenceAuthority(t, db, path)
				before = coexistenceRows(t, db)
				db.Close()
			}
			db := openSynthetic(t, path)
			v, e := db.SchemaVersion()
			if e != nil || v != LatestSchemaVersion() {
				t.Fatalf("version %d %v", v, e)
			}
			after := coexistenceRows(t, db)
			for table, rows := range before {
				if table != "schema_migrations" && table != "sqlite_master" && after[table] != rows {
					t.Fatalf("changed prior %s", table)
				}
			}
			asset := networkAsset(t, db, 1, "192.0.2.5")
			r := networkImport(t, db, 1, asset, networkBytes(t))
			for i := 0; i < 2; i++ {
				if e := db.migrate(); e != nil {
					t.Fatal(e)
				}
				db.Close()
				db = openSynthetic(t, path)
				a, e := db.GetNetworkAssessment(r.ID, 1)
				if e != nil || a == nil {
					t.Fatal("reopen lost assessment")
				}
			}
			if scalarSynthetic(t, db, `SELECT count(*) FROM schema_migrations WHERE version IN (37,38,39)`) != 3 {
				t.Fatal("migration registrations changed")
			}
		})
	}
}

func TestNetworkAssessmentInvalidInput(t *testing.T) {
	db, _, asset := networkDB(t)
	for _, b := range [][]byte{nil, []byte(`{"schema":"unsupported"}`), make([]byte, na.MaxBytes+1)} {
		if r, e := db.ImportNetworkAssessment(1, asset, b); e == nil || r != nil {
			t.Fatal("invalid report published result")
		}
	}
	if scalarSynthetic(t, db, `SELECT count(*) FROM network_assessments`) != 0 || scalarSynthetic(t, db, `SELECT count(*) FROM findings`) != 0 {
		t.Fatal("invalid report persisted data")
	}
}
