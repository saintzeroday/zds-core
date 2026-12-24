package datasec

import (
	"testing"
	"time"
)

func TestGovernanceBoundaries(t *testing.T) {
	now := time.Unix(10000, 0)
	for _, tc := range []struct {
		name, class, op string
		tenant          int64
		age             time.Duration
		want            bool
	}{
		{"public-export", "public", "export", 1, 0, true}, {"wrong-tenant", "public", "read", 2, 0, false},
		{"internal-export", "internal", "export", 1, 0, false}, {"expired", "public", "read", 1, 31 * 24 * time.Hour, false},
		{"protected-evidence", "evidence", "backup", 1, 100 * 24 * time.Hour, true}, {"raw-backup", "raw-connector-imports", "backup", 1, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, e := Govern(1, tc.class, []byte("synthetic"), now)
			if e != nil {
				t.Fatal(e)
			}
			if got := r.Permit(tc.tenant, tc.op, now.Add(tc.age)) == nil; got != tc.want {
				t.Fatalf("allowed=%v", got)
			}
		})
	}
	for _, class := range []string{"credentials/secrets", "pii", "customer-confidential", "unknown"} {
		if _, e := Govern(1, class, []byte("synthetic"), now); e == nil {
			t.Fatalf("accepted %s", class)
		}
	}
	if _, e := Govern(1, "public", []byte("-----BEGIN PRIVATE KEY-----"), now); e == nil {
		t.Fatal("secret downgrade")
	}
	r, _ := Govern(1, "public", []byte("synthetic"), now)
	deleted, e := r.Tombstone(1, now.Add(31*24*time.Hour))
	if e != nil || deleted.SHA256 != r.SHA256 || deleted.Permit(1, "read", now.Add(31*24*time.Hour)) == nil {
		t.Fatal("invalid tombstone")
	}
	protected, _ := Govern(1, "evidence", []byte("synthetic"), now)
	if _, e := protected.Tombstone(1, now.Add(100*24*time.Hour)); e == nil {
		t.Fatal("protected evidence deleted")
	}
}
