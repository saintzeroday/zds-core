package store

import (
	"fmt"
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/model"
)

// BenchmarkAssetIDLookup compares the prior per-address lookup pattern with
// the bounded batch query on the same in-memory SQLite dataset.
func BenchmarkAssetIDLookup(b *testing.B) {
	db, err := Open(":memory:")
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = db.Close() })
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	ips := make([]string, 500)
	for i := range ips {
		ips[i] = fmt.Sprintf("10.20.%d.%d", i/254, i%254+1)
		if _, err := db.InsertAsset(&model.Asset{TenantID: 1, Context: "internal", IPAddress: ips[i], FirstSeen: now, LastSeen: now}); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportAllocs()
	b.Run("per_address", func(b *testing.B) {
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			for _, ip := range ips {
				if _, err := db.GetAssetByIP("internal", ip, 1); err != nil {
					b.Fatal(err)
				}
			}
		}
	})
	b.Run("batch_500", func(b *testing.B) {
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			ids, err := db.GetAssetIDsByIP("internal", ips, 1)
			if err != nil || len(ids) != len(ips) {
				b.Fatalf("batch lookup returned %d IDs, err=%v", len(ids), err)
			}
		}
	})
}
