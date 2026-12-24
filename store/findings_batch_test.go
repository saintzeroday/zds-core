package store

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/model"
)

func TestUpsertFindingsBatchMatchesSingleSemanticsAndRollsBack(t *testing.T) {
	db := mustOpen(t)
	assetID, err := db.InsertAsset(&model.Asset{TenantID: 1, Context: "fixture", IPAddress: "192.0.2.1", FirstSeen: time.Now(), LastSeen: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	base := &model.Finding{TenantID: 1, AssetID: assetID, Scanner: "fixture", Category: "test", Title: "existing", Severity: "low", FingerprintHash: "tenant-1-existing", DiscoveredAt: time.Now()}
	firstID, created, err := db.UpsertFinding(base)
	if err != nil || !created {
		t.Fatalf("seed upsert: id=%d created=%v err=%v", firstID, created, err)
	}

	updated := *base
	updated.Severity = "high"
	updated.Evidence = "refreshed"
	newFinding := &model.Finding{TenantID: 1, AssetID: assetID, Scanner: "fixture", Category: "test", Title: "new", Severity: "medium", FingerprintHash: "tenant-1-new", DiscoveredAt: time.Now()}
	otherTenant := *base
	otherTenant.TenantID = 2
	otherTenant.FingerprintHash = base.FingerprintHash
	if _, err := db.conn.Exec(`INSERT INTO tenants (id,name,slug) VALUES (2,'Fixture Tenant','fixture-tenant')`); err != nil {
		t.Fatal(err)
	}
	otherAssetID, err := db.InsertAsset(&model.Asset{TenantID: 2, Context: "fixture", IPAddress: "192.0.2.3", FirstSeen: time.Now(), LastSeen: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	otherTenant.AssetID = otherAssetID
	ids, inserted, err := db.UpsertFindings([]*model.Finding{&updated, newFinding, &otherTenant})
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) != 3 || len(inserted) != 3 || ids[0] != firstID || inserted[0] || !inserted[1] || !inserted[2] {
		t.Fatalf("batch results ids=%v inserted=%v", ids, inserted)
	}
	got, err := db.GetFinding(firstID, 1)
	if err != nil || got.Severity != "high" || got.Evidence != "refreshed" {
		t.Fatalf("existing finding update mismatch: got=%+v err=%v", got, err)
	}

	if _, err := db.conn.Exec(`CREATE TRIGGER reject_batch_finding BEFORE INSERT ON findings WHEN NEW.title='reject' BEGIN SELECT RAISE(ABORT, 'fixture rejection'); END`); err != nil {
		t.Fatal(err)
	}
	changedAgain := updated
	changedAgain.Severity = "critical"
	failed := &model.Finding{TenantID: 1, AssetID: assetID, Scanner: "fixture", Category: "test", Title: "reject", Severity: "high", FingerprintHash: "reject-fingerprint", DiscoveredAt: time.Now()}
	if _, _, err := db.UpsertFindings([]*model.Finding{&changedAgain, failed}); err == nil {
		t.Fatal("expected injected batch error")
	}
	got, err = db.GetFinding(firstID, 1)
	if err != nil || got.Severity != "high" {
		t.Fatalf("failed batch partially updated existing row: got=%+v err=%v", got, err)
	}
	if count := scalarSynthetic(t, db, `SELECT count(*) FROM findings WHERE fingerprint_hash='reject-fingerprint'`); count != 0 {
		t.Fatalf("failed batch left %d inserted rows", count)
	}
	if ids, created, err := db.UpsertFindings(nil); err != nil || len(ids) != 0 || len(created) != 0 {
		t.Fatalf("empty batch = (%v,%v,%v), want empty success", ids, created, err)
	}
	if _, _, err := db.UpsertFindings([]*model.Finding{nil}); err == nil {
		t.Fatal("nil finding must be rejected before starting transaction")
	}
}

// These benchmarks compare repeated autocommit upserts with the same upserts
// executed inside one transaction. They use only a disposable file-backed WAL
// database so SQLite commit cost is represented without touching app data.
func BenchmarkUpsertFindingBatch(b *testing.B) {
	db, err := Open(filepath.Join(b.TempDir(), "findings-bench.db"))
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = db.Close() })
	assetID, err := db.InsertAsset(&model.Asset{TenantID: 1, Context: "fixture", IPAddress: "192.0.2.2", FirstSeen: time.Now(), LastSeen: time.Now()})
	if err != nil {
		b.Fatal(err)
	}
	const batchSize = 100
	values := make([]model.Finding, batchSize)
	ptrs := make([]*model.Finding, batchSize)
	for i := range values {
		values[i] = model.Finding{TenantID: 1, AssetID: assetID, Scanner: "fixture", Category: "test", Title: fmt.Sprintf("finding-%d", i), Severity: "low", FingerprintHash: fmt.Sprintf("batch-benchmark-%d", i), DiscoveredAt: time.Now()}
		ptrs[i] = &values[i]
	}
	if _, _, err := db.UpsertFindings(ptrs); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.Run("single_autocommit_100", func(b *testing.B) {
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			for _, finding := range ptrs {
				if _, _, err := db.UpsertFinding(finding); err != nil {
					b.Fatal(err)
				}
			}
		}
	})
	b.Run("single_transaction_100", func(b *testing.B) {
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if _, _, err := db.UpsertFindings(ptrs); err != nil {
				b.Fatal(err)
			}
		}
	})
}
