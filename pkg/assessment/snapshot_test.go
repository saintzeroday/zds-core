package assessment

import (
	"bytes"
	"encoding/json"
	"math"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/model"
)

func fixture() Snapshot {
	s := Snapshot{TenantID: 2, Source: "synthetic", Provenance: "fixture-v1", ObservedAt: 100, Scope: []int64{3, 4}, Coverage: []Coverage{{3, "complete"}, {4, "complete"}}, Assets: []model.Asset{{ID: 3, TenantID: 2, Hostname: "fixture-a"}, {ID: 4, TenantID: 2, Hostname: "fixture-b"}}}
	for i := int64(1); i <= 2; i++ {
		f := model.Finding{ID: i, TenantID: 2, AssetID: i + 2, Scanner: s.Source, Title: "fixture", State: model.StateOpen}
		f.FingerprintHash = model.Fingerprint(f.Scanner, f.AssetID, "fixture", "check")
		s.Findings = append(s.Findings, f)
	}
	return s
}
func baseline(t *testing.T, s Snapshot) Snapshot {
	t.Helper()
	b, e := Baseline(s)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func snapshotID(t *testing.T, s Snapshot) string {
	t.Helper()
	id, e := SnapshotID(s)
	if e != nil {
		t.Fatal(e)
	}
	return id
}
func later() Snapshot { s := fixture(); s.ObservedAt++; return s }
func statuses(d Drift, kind string) map[int64]string {
	m := map[int64]string{}
	for _, c := range d.Changes {
		if c.Kind == kind {
			m[c.AssetID] = c.Status
		}
	}
	return m
}

func TestDeterministicBaseline(t *testing.T) {
	s := fixture()
	original, _ := json.Marshal(s)
	b := baseline(t, s)
	s.Scope[0], s.Scope[1] = s.Scope[1], s.Scope[0]
	s.Coverage[0], s.Coverage[1] = s.Coverage[1], s.Coverage[0]
	s.Assets[0], s.Assets[1] = s.Assets[1], s.Assets[0]
	s.Findings[0], s.Findings[1] = s.Findings[1], s.Findings[0]
	if snapshotID(t, b) != snapshotID(t, s) {
		t.Fatal("ordering changed commitment")
	}
	f := fixture()
	after, _ := json.Marshal(f)
	if !bytes.Equal(original, after) {
		t.Fatal("fixture changed")
	}
	s.Assets[0].Hostname = "mutated"
	if b.Assets[1].Hostname != "fixture-b" {
		t.Fatal("baseline aliases input")
	}
	c := fixture()
	c.Assets[0].LastSeen = time.Unix(90, 0).In(time.FixedZone("fixture", 3600))
	utc := fixture()
	utc.Assets[0].LastSeen = time.Unix(90, 0).UTC()
	if snapshotID(t, c) != snapshotID(t, utc) {
		t.Fatal("equivalent time unstable")
	}
}

func TestDriftSemantics(t *testing.T) {
	cases := []struct {
		name        string
		edit        func(*Snapshot)
		find, asset map[int64]string
		gaps        int
	}{
		{"unchanged", func(s *Snapshot) {}, map[int64]string{3: "unchanged", 4: "unchanged"}, map[int64]string{3: "unchanged", 4: "unchanged"}, 0},
		{"changed", func(s *Snapshot) { s.Findings[0].Severity = "high"; s.Assets[0].OSVersion = "2" }, map[int64]string{3: "changed", 4: "unchanged"}, map[int64]string{3: "changed", 4: "unchanged"}, 0},
		{"no longer observed", func(s *Snapshot) { s.Findings = s.Findings[1:]; s.Assets = s.Assets[1:] }, map[int64]string{3: "no_longer_observed", 4: "unchanged"}, map[int64]string{3: "no_longer_observed", 4: "unchanged"}, 0},
		{"partial", func(s *Snapshot) { s.Findings = s.Findings[1:]; s.Coverage[0].Status = "partial" }, map[int64]string{3: "unknown", 4: "unchanged"}, map[int64]string{3: "unchanged", 4: "unchanged"}, 1},
		{"collector missing", func(s *Snapshot) { s.Findings = s.Findings[1:]; s.Assets = s.Assets[1:]; s.Coverage = s.Coverage[1:] }, map[int64]string{3: "unknown", 4: "unchanged"}, map[int64]string{3: "unknown", 4: "unchanged"}, 1},
		{"metadata only", func(s *Snapshot) {
			s.Provenance = "fixture-v2"
			s.Findings[0].UpdatedAt = time.Unix(99, 0)
			s.Findings[0].DiscoveredAt = time.Unix(98, 0)
			s.Assets[0].LastSeen = time.Unix(99, 0)
			s.Assets[0].FirstSeen = time.Unix(90, 0)
			s.Assets[0].AgentLastHeartbeat = time.Unix(99, 0)
			s.Assets[0].LastAuthenticatedScan = time.Unix(99, 0)
		}, map[int64]string{3: "unchanged", 4: "unchanged"}, map[int64]string{3: "unchanged", 4: "unchanged"}, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := fixture()
			b := later()
			tc.edit(&b)
			input, _ := json.Marshal(b)
			d, e := Compare(a, b)
			if e != nil {
				t.Fatal(e)
			}
			if !reflect.DeepEqual(statuses(d, "finding"), tc.find) || !reflect.DeepEqual(statuses(d, "asset"), tc.asset) || len(d.UnknownCoverage) != tc.gaps {
				t.Fatalf("unexpected drift: %+v", d)
			}
			out, _ := json.Marshal(b)
			if !bytes.Equal(input, out) {
				t.Fatal("mutated input")
			}
			if d.BaselineID == d.SnapshotID {
				t.Fatal("metadata not committed")
			}
		})
	}
	// Known presence now is not evidence of a newly added item if before coverage
	// was incomplete. Coverage gaps remain even when both observed sets are empty.
	for _, status := range []string{"complete", "partial", "missing"} {
		t.Run("added from "+status, func(t *testing.T) {
			a := fixture()
			a.Assets = a.Assets[1:]
			a.Findings = a.Findings[1:]
			a.Coverage[0].Status = status
			d, e := Compare(a, later())
			if e != nil {
				t.Fatal(e)
			}
			want := "added"
			if status != "complete" {
				want = "unknown"
			}
			if statuses(d, "finding")[3] != want || statuses(d, "asset")[3] != want {
				t.Fatal(d)
			}
		})
	}
	a := fixture()
	a.Findings = nil
	a.Assets = nil
	a.Coverage = nil
	b := a
	b.ObservedAt++
	d, e := Compare(a, b)
	if e != nil || len(d.UnknownCoverage) != 2 || len(d.Changes) != 0 {
		t.Fatalf("empty unknown became clean: %+v %v", d, e)
	}
}

func TestSnapshotRejectsMalformedAndUnbounded(t *testing.T) {
	cases := []struct {
		name string
		edit func(*Snapshot)
	}{
		{"version", func(s *Snapshot) { s.Version = "other" }}, {"tenant", func(s *Snapshot) { s.TenantID = 0 }},
		{"source", func(s *Snapshot) { s.Source = "" }}, {"provenance", func(s *Snapshot) { s.Provenance = "\n" }}, {"time", func(s *Snapshot) { s.ObservedAt = 0 }}, {"time range", func(s *Snapshot) { s.ObservedAt = math.MaxInt64 }},
		{"empty scope", func(s *Snapshot) { s.Scope = nil }}, {"scope duplicate", func(s *Snapshot) { s.Scope = append(s.Scope, 3) }}, {"scope zero", func(s *Snapshot) { s.Scope[0] = 0 }}, {"scope bound", func(s *Snapshot) { s.Scope = make([]int64, MaxAssets+1) }},
		{"coverage duplicate", func(s *Snapshot) { s.Coverage = append(s.Coverage, s.Coverage[0]) }}, {"coverage outside", func(s *Snapshot) { s.Coverage[0].AssetID = 99 }}, {"coverage status", func(s *Snapshot) { s.Coverage[0].Status = "clean" }}, {"missing contradiction", func(s *Snapshot) { s.Coverage[0].Status = "missing" }},
		{"mixed asset tenant", func(s *Snapshot) { s.Assets[0].TenantID++ }}, {"asset outside", func(s *Snapshot) { s.Assets[0].ID = 99 }}, {"duplicate asset", func(s *Snapshot) { s.Assets = append(s.Assets, s.Assets[0]) }}, {"asset bound", func(s *Snapshot) { s.Assets = make([]model.Asset, MaxAssets+1) }},
		{"finding bound", func(s *Snapshot) { s.Findings = make([]model.Finding, MaxFindings+1) }}, {"mixed finding tenant", func(s *Snapshot) { s.Findings[0].TenantID++ }}, {"finding asset missing", func(s *Snapshot) { s.Findings[0].AssetID = 99 }}, {"source conflict", func(s *Snapshot) { s.Findings[0].Scanner = "other" }}, {"finding id", func(s *Snapshot) { s.Findings[0].ID = 0 }},
		{"duplicate finding", func(s *Snapshot) { s.Findings = append(s.Findings, s.Findings[0]) }}, {"id conflict", func(s *Snapshot) { s.Findings[1].ID = s.Findings[0].ID }}, {"fingerprint conflict", func(s *Snapshot) { s.Findings[1].FingerprintHash = s.Findings[0].FingerprintHash }}, {"bad fingerprint", func(s *Snapshot) { s.Findings[0].FingerprintHash = "x" }},
		{"utf8", func(s *Snapshot) { s.Findings[0].Title = "\xff" }}, {"field size", func(s *Snapshot) { s.Assets[0].Hostname = strings.Repeat("x", MaxFieldBytes+1) }}, {"nan", func(s *Snapshot) { s.Findings[0].CVSSBaseScore = math.NaN() }}, {"score", func(s *Snapshot) { s.Findings[0].EPSSScore = 2 }}, {"port", func(s *Snapshot) { s.Findings[0].Port = 65536 }}, {"state", func(s *Snapshot) { s.Findings[0].State = "clean" }}, {"model time", func(s *Snapshot) { s.Assets[0].LastSeen = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := fixture()
			tc.edit(&s)
			if _, e := Baseline(s); e == nil {
				t.Fatal("accepted malformed snapshot")
			}
		})
	}
	s := fixture()
	s.Findings = nil
	for i := 0; i < MaxFindings; i++ {
		f := fixture().Findings[0]
		f.ID = int64(i + 1)
		f.FingerprintHash = model.Fingerprint(f.Scanner, 3, "fixture", strings.Repeat("x", i+1))
		f.Evidence = strings.Repeat("x", MaxFieldBytes)
		s.Findings = append(s.Findings, f)
	}
	if _, err := Baseline(s); err == nil {
		t.Fatal("aggregate bound ignored")
	}
}

func TestComparisonRejectsScopeAndIdentityConflicts(t *testing.T) {
	cases := []struct {
		name string
		edit func(*Snapshot)
	}{
		{"tenant", func(s *Snapshot) {
			s.TenantID++
			for i := range s.Findings {
				s.Findings[i].TenantID = s.TenantID
			}
			for i := range s.Assets {
				s.Assets[i].TenantID = s.TenantID
			}
		}},
		{"source", func(s *Snapshot) {
			s.Source = "other"
			for i := range s.Findings {
				s.Findings[i].Scanner = s.Source
			}
		}},
		{"scope", func(s *Snapshot) { s.Scope = append(s.Scope, 5) }}, {"same time", func(s *Snapshot) { s.ObservedAt = 100 }}, {"earlier", func(s *Snapshot) { s.ObservedAt = 99 }},
		{"reassigned fingerprint", func(s *Snapshot) { s.Findings[0].FingerprintHash = model.Fingerprint("synthetic", 3, "other", "check") }}, {"reassigned id", func(s *Snapshot) { s.Findings[0].ID = 9 }}, {"reassigned asset", func(s *Snapshot) { s.Findings[0].AssetID = 4 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := later()
			tc.edit(&s)
			if _, e := Compare(fixture(), s); e == nil {
				t.Fatal("accepted conflict")
			}
		})
	}
}

func TestUTCYearBoundary(t *testing.T) {
	s := fixture()
	s.Assets[0].LastSeen = time.Unix(99, 0).In(time.FixedZone("negative offset fixture", -3600))
	got := baseline(t, s)
	if got.Assets[0].LastSeen.Year() != 1970 || got.Assets[0].LastSeen.Location() != time.UTC {
		t.Fatal("validated local year instead of UTC")
	}
}

func TestZeroTimeCanonicalZone(t *testing.T) {
	a := fixture()
	b := fixture()
	b.Assets[0].LastSeen = time.Time{}.In(time.FixedZone("fixture", 3600))
	if snapshotID(t, a) != snapshotID(t, b) {
		t.Fatal("zero instant zone changed commitment")
	}
}
