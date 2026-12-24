package assessment

import (
	"testing"

	"github.com/saintzeroday/zds-core/chain"
)

func TestObservationCustodyRejectsExistingMetadataConflict(t *testing.T) {
	b, c := fixture(), later()
	raw, err := ObservationBytes(b, &c)
	if err != nil {
		t.Fatal(err)
	}
	expect := Expectations{TenantID: 2, Source: b.Source, BaselineID: snapshotID(t, b), SnapshotID: snapshotID(t, c)}
	for _, tc := range []struct {
		name, org string
		kind      chain.RecordType
	}{
		{"foreign-tenant", "99", chain.RecordCustody},
		{"wrong-kind", "2", chain.RecordFinding},
		{"correct", "2", chain.RecordCustody},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, e := chain.Open(t.TempDir())
			if e != nil {
				t.Fatal(e)
			}
			defer a.(interface{ Close() error }).Close()
			if e = a.Append("assessment:"+hash(raw), tc.kind, chain.Hash(raw), tc.org, 100); e != nil {
				t.Fatal(e)
			}
			p, e := AnchorObservation(raw, expect, a)
			if tc.name == "correct" {
				if e != nil || p == nil {
					t.Fatal("valid retry rejected", e)
				}
			} else if e == nil || p != nil {
				t.Fatal("wrong metadata exported as success")
			}
		})
	}
}
