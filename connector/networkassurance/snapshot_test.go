package networkassurance

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"

	"github.com/saintzeroday/zds-core/pkg/assessment"
)

func TestSnapshotReportNormalization(t *testing.T) {
	data, e := os.ReadFile("testdata/ios-report.json")
	if e != nil {
		t.Fatal(e)
	}
	report, e := Parse(data)
	if e != nil {
		t.Fatal(e)
	}
	ids := []int64{}
	for i := range Findings(report, 1, 7) {
		ids = append(ids, int64(i+1))
	}
	input := SnapshotReport{AssetID: 7, SHA256: Hash(data), Data: data, FindingIDs: ids}
	s, e := Snapshot(1, []int64{7, 8}, 100, []SnapshotReport{input})
	if e != nil {
		t.Fatal(e)
	}
	s2, e := Snapshot(1, []int64{8, 7}, 100, []SnapshotReport{input})
	if e != nil || !reflect.DeepEqual(s, s2) {
		t.Fatal("canonical scope", e)
	}
	for _, f := range s.Findings {
		if f.Scanner != Source || f.TenantID != 1 || f.AssetID != 7 || f.State != "open" {
			t.Fatal("untrusted identity")
		}
	}
	// Label changes alter provenance but never host identity or fingerprints.
	report.Identity.Asset = "other-label"
	report.Identity.Customer = "other-tenant"
	report.GeneratedAt = report.GeneratedAt.AddDate(0, 0, 1)
	b, _ := json.Marshal(report)
	changed := input
	changed.Data = b
	changed.SHA256 = Hash(b)
	c, e := Snapshot(1, []int64{7, 8}, 200, []SnapshotReport{changed})
	if e != nil {
		t.Fatal(e)
	}
	for i, f := range c.Findings {
		if f.ID != s.Findings[i].ID || f.FingerprintHash != s.Findings[i].FingerprintHash {
			t.Fatal("unstable identity")
		}
	}
	if c.Provenance == s.Provenance {
		t.Fatal("source evidence not bound")
	}
	if _, e = assessment.Compare(s, c); e != nil {
		t.Fatal(e)
	}
	foreign := c
	foreign.Source = "other-source"
	foreign.Findings = nil
	if _, e = assessment.Compare(s, foreign); e == nil {
		t.Fatal("mixed sources")
	}
	for _, tc := range []struct {
		name    string
		scope   []int64
		reports []SnapshotReport
	}{
		{"foreign-asset", []int64{8}, []SnapshotReport{input}},
		{"duplicate-asset", []int64{7}, []SnapshotReport{input, input}},
		{"empty-scope", nil, []SnapshotReport{input}},
		{"bad-hash", []int64{7}, []SnapshotReport{{AssetID: 7, SHA256: Hash([]byte("other")), Data: data, FindingIDs: ids}}},
		{"missing-finding-identity", []int64{7}, []SnapshotReport{{AssetID: 7, SHA256: Hash(data), Data: data}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, e := Snapshot(1, tc.scope, 100, tc.reports); e == nil {
				t.Fatal("invalid snapshot accepted")
			}
		})
	}
}
