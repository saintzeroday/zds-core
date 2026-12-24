package store

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"

	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/pkg/assessment"
)

func TestNetworkDriftIdentityAndCoverage(t *testing.T) {
	db := mustOpen(t)
	asset, err := db.InsertAsset(&model.Asset{TenantID: 1, Context: "internal", IPAddress: "192.0.2.200"})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("../connector/networkassurance/testdata/ios-report.json")
	if err != nil {
		t.Fatal(err)
	}
	imported, err := db.ImportNetworkAssessment(1, asset, raw)
	if err != nil {
		t.Fatal(err)
	}
	before, _, err := db.NetworkSnapshot(1, []int64{asset}, []int64{imported.ID}, 100)
	if err != nil {
		t.Fatal(err)
	}
	if before.Coverage[0].Status != "partial" {
		t.Fatal("partial report became complete")
	}
	again, _, err := db.NetworkSnapshot(1, []int64{asset}, []int64{imported.ID}, 100)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(before)
	a, _ := json.Marshal(again)
	if !bytes.Equal(a, b) {
		t.Fatal("snapshot not stable")
	}
	changed := before
	changed.ObservedAt = 200
	changed.Findings = nil
	d, err := assessment.Compare(before, changed)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range d.Changes {
		if c.Kind == "finding" && c.Status != "unknown" {
			t.Fatal("partial missing finding resolved")
		}
	}
	// Other scanner state is not included in this source snapshot.
	unrelated := model.Finding{TenantID: 1, AssetID: asset, Scanner: "other", ScannerFindingID: "test", Title: "unrelated", State: model.StateOpen, FingerprintHash: model.Fingerprint("other", asset, "fixture", "other")}
	if _, _, err = db.UpsertFinding(&unrelated); err != nil {
		t.Fatal(err)
	}
	after, _, err := db.NetworkSnapshot(1, []int64{asset}, []int64{imported.ID}, 100)
	if err != nil {
		t.Fatal(err)
	}
	a, _ = json.Marshal(after)
	if !bytes.Equal(a, b) {
		t.Fatal("other source contaminated snapshot")
	}
	for _, tc := range []struct {
		name       string
		tenant     int64
		scope, ids []int64
	}{
		{"wrong-tenant", 2, []int64{asset}, []int64{imported.ID}},
		{"wrong-resource", 1, []int64{999999}, []int64{imported.ID}},
		{"wrong-report", 1, []int64{asset}, []int64{999999}},
		{"duplicate-resource-report", 1, []int64{asset}, []int64{imported.ID, imported.ID}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := db.NetworkSnapshot(tc.tenant, tc.scope, tc.ids, 100); err == nil {
				t.Fatal("bad scope accepted")
			}
		})
	}
	// A corrupted host mapping is not trusted just because the report hash matches.
	if _, err = db.conn.Exec(`UPDATE network_assessments SET finding_ids='[999999,999998,999997,999996]' WHERE id=?`, imported.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err = db.NetworkSnapshot(1, []int64{asset}, []int64{imported.ID}, 100); err == nil {
		t.Fatal("tampered finding mapping accepted")
	}
}
