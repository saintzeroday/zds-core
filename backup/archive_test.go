package backup

import (
	"bytes"
	"github.com/saintzeroday/zds-core/datasec"
	"testing"
	"time"
)

func TestArchiveBoundaries(t *testing.T) {
	now := time.Now()
	data := []byte(`{"synthetic":true}`)
	record, err := datasec.Govern(1, "evidence", data, now)
	if err != nil {
		t.Fatal(err)
	}
	a := Archive{"zds-backup-v1", 1, now.Unix(), now.Add(24 * time.Hour).Unix(), []ArchiveEntry{{"evidence.json", record, data}}}
	key := bytes.Repeat([]byte{31}, 32)
	raw, err := SealArchive(a, key, now)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, data) {
		t.Fatal("plaintext backup")
	}
	for _, tc := range []struct {
		name     string
		raw, key []byte
		tenant   int64
		now      time.Time
		pass     bool
	}{
		{"restore", raw, key, 1, now, true}, {"partial", raw[:len(raw)/2], key, 1, now, false}, {"wrong-tenant", raw, key, 2, now, false}, {"wrong-key", raw, bytes.Repeat([]byte{32}, 32), 1, now, false}, {"expired", raw, key, 1, now.Add(25 * time.Hour), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, e := OpenArchive(tc.raw, tc.key, tc.tenant, tc.now)
			if (e == nil) != tc.pass {
				t.Fatalf("error=%v", e)
			}
			if e == nil && !bytes.Equal(out.Entries[0].Data, data) {
				t.Fatal("restored bytes changed")
			}
		})
	}
	tampered := bytes.Clone(raw)
	tampered[len(tampered)/2] ^= 1
	if _, e := OpenArchive(tampered, key, 1, now); e == nil {
		t.Fatal("altered backup accepted")
	}
	a.Entries[0].Record.Class = "credentials/secrets"
	if _, e := SealArchive(a, key, now); e == nil {
		t.Fatal("secret included")
	}
	a.Entries[0].Record = record
	a.Entries[0].Name = "../escape"
	if _, e := SealArchive(a, key, now); e == nil {
		t.Fatal("path escaped")
	}
}
