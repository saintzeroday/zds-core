package store

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func malcolmBytes(t *testing.T) []byte {
	t.Helper()
	b, e := os.ReadFile("../connector/malcolm/testdata/documents.json")
	if e != nil {
		t.Fatal(e)
	}
	return b
}

func TestMalcolmImportAtomicScopedIdempotentAndPersistent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "core.db")
	db := openSynthetic(t, path)
	asset := networkAsset(t, db, 1, "192.0.2.20")
	b := malcolmBytes(t)
	first, e := db.ImportMalcolm(1, asset, b)
	if e != nil {
		t.Fatal(e)
	}
	if first.Documents != 2 || first.Alerts != 1 || first.NewFindings != 1 || first.NewDocuments != 2 {
		t.Fatalf("import = %+v", first)
	}
	second, e := db.ImportMalcolm(1, asset, b)
	if e != nil || !second.Duplicate || second.BatchID != first.BatchID || second.NewFindings != 0 {
		t.Fatalf("duplicate = %+v %v", second, e)
	}
	var v any
	json.Unmarshal(b, &v)
	formatted, _ := json.Marshal(v)
	third, e := db.ImportMalcolm(1, asset, formatted)
	if e != nil || third.NewDocuments != 0 || third.NewFindings != 0 {
		t.Fatalf("reformatted = %+v %v", third, e)
	}
	findings, e := db.ListFindingsByTenant(1)
	if e != nil || len(findings) != 1 || findings[0].AssetID != asset || findings[0].Severity != "medium" || findings[0].Scanner != "malcolm-suricata" || !strings.Contains(findings[0].Evidence, "1:synthetic-session") {
		t.Fatalf("findings = %+v %v", findings, e)
	}
	if _, e = db.ImportMalcolm(2, asset, b); e == nil {
		t.Fatal("cross tenant import accepted")
	}
	if other, e := db.GetMalcolmBatch(first.BatchID, 2); e != nil || other != nil {
		t.Fatal("cross tenant evidence read")
	}
	if e = db.Close(); e != nil {
		t.Fatal(e)
	}
	db = openSynthetic(t, path)
	saved, e := db.GetMalcolmBatch(first.BatchID, 1)
	if e != nil || saved == nil || !bytes.Equal(saved.Envelope, b) {
		t.Fatal("restart lost source evidence")
	}
	list, e := db.ListMalcolmBatches(1)
	if e != nil || len(list) != 2 {
		t.Fatal("restart lost history")
	}
}

func TestMalcolmImportRollsBackNewDocumentsOnIdentityConflict(t *testing.T) {
	db := mustOpen(t)
	asset := networkAsset(t, db, 1, "192.0.2.20")
	b := malcolmBytes(t)
	if _, e := db.ImportMalcolm(1, asset, b); e != nil {
		t.Fatal(e)
	}
	// The first document is new. The second reuses an identity with changed data.
	changed := strings.Replace(string(b), "synthetic-alert-1", "new-alert", 1)
	changed = strings.Replace(changed, "Csynthetic", "Cchanged", 1)
	if _, e := db.ImportMalcolm(1, asset, []byte(changed)); e == nil {
		t.Fatal("changed identity accepted")
	}
	for table, want := range map[string]int64{"malcolm_batches": 1, "malcolm_documents": 2, "malcolm_batch_documents": 2, "findings": 1} {
		if got := scalarSynthetic(t, db, "SELECT COUNT(*) FROM "+table); got != want {
			t.Fatalf("%s rows = %d, want %d", table, got, want)
		}
	}
	wrong := networkAsset(t, db, 1, "192.0.2.99")
	if _, e := db.ImportMalcolm(1, wrong, b); e == nil {
		t.Fatal("unrelated asset accepted")
	}
}

func TestMalcolmIngestionReplayRetainsBothExportsAndOriginalFinding(t *testing.T) {
	db := mustOpen(t)
	asset := networkAsset(t, db, 1, "192.0.2.20")
	var export map[string]any
	if err := json.Unmarshal(malcolmBytes(t), &export); err != nil {
		t.Fatal(err)
	}
	setIngested := func(value string) []byte {
		for _, hit := range export["results"].([]any) {
			source := hit.(map[string]any)["_source"].(map[string]any)
			source["event"].(map[string]any)["ingested"] = value
		}
		input, err := json.Marshal(export)
		if err != nil {
			t.Fatal(err)
		}
		return input
	}
	firstBytes := setIngested("2026-11-10T12:01:00Z")
	first, err := db.ImportMalcolm(1, asset, firstBytes)
	if err != nil {
		t.Fatal(err)
	}
	before, err := db.ListFindingsByTenant(1)
	if err != nil || len(before) != 1 {
		t.Fatal("original finding missing")
	}
	secondBytes := setIngested("2026-11-10T12:02:00Z")
	second, err := db.ImportMalcolm(1, asset, secondBytes)
	if err != nil || second.BatchID == first.BatchID || second.NewDocuments != 0 || second.NewFindings != 0 || second.MetadataRefreshes != 2 {
		t.Fatalf("ingestion replay: %+v %v", second, err)
	}
	for _, want := range []struct {
		id   int64
		data []byte
	}{{first.BatchID, firstBytes}, {second.BatchID, secondBytes}} {
		batch, err := db.GetMalcolmBatch(want.id, 1)
		if err != nil || batch == nil || !bytes.Equal(batch.Envelope, want.data) {
			t.Fatal("ingestion replay lost original source bytes")
		}
	}
	after, err := db.ListFindingsByTenant(1)
	if err != nil || len(after) != 1 || after[0].ID != before[0].ID || after[0].RawOutput != before[0].RawOutput {
		t.Fatal("ingestion replay changed the original finding")
	}
	retry, err := db.ImportMalcolm(1, asset, secondBytes)
	if err != nil || !retry.Duplicate || retry.BatchID != second.BatchID || retry.NewFindings != 0 {
		t.Fatal("replayed export was not idempotent")
	}
	// A processing timestamp is the sole exception: changes to captured facts
	// must still reject the whole transaction, including new leading documents.
	changed := strings.Replace(string(setIngested("2026-11-10T12:03:00Z")), "Csynthetic", "Cchanged", 1)
	if _, err := db.ImportMalcolm(1, asset, []byte(changed)); err == nil {
		t.Fatal("capture evidence changed under an existing identity")
	}
	if count := scalarSynthetic(t, db, "SELECT COUNT(*) FROM malcolm_batches"); count != 2 {
		t.Fatal("failed replay retained a partial batch")
	}
	malformed := setIngested("not-a-timestamp")
	if _, err := db.ImportMalcolm(1, asset, malformed); err == nil {
		t.Fatal("malformed metadata was treated as a processing timestamp")
	}
}

func TestMalcolmConcurrentImportAcrossHandles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "core.db")
	one := openSynthetic(t, path)
	asset := networkAsset(t, one, 1, "192.0.2.20")
	two := openSynthetic(t, path)
	b := malcolmBytes(t)
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for _, db := range []*DB{one, two} {
		wg.Add(1)
		go func(db *DB) { defer wg.Done(); _, e := db.ImportMalcolm(1, asset, b); errs <- e }(db)
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		if e != nil {
			t.Fatal(e)
		}
	}
	if n := scalarSynthetic(t, one, `SELECT COUNT(*) FROM findings`); n != 1 {
		t.Fatal("concurrent import duplicated finding")
	}
}

func TestMalcolmMigrationFrom42PreservesExistingRecords(t *testing.T) {
	path := filepath.Join(t.TempDir(), "core.db")
	db := openSynthetic(t, path)
	asset := networkAsset(t, db, 1, "192.0.2.20")
	for _, statement := range []string{`DROP TABLE execution_host_reservations`, `DROP TABLE execution_hosts`, `DROP TABLE malcolm_batch_documents`, `DROP TABLE malcolm_documents`, `DROP TABLE malcolm_batches`, `DELETE FROM schema_migrations WHERE version>=43`} {
		if _, e := db.conn.Exec(statement); e != nil {
			t.Fatal(e)
		}
	}
	if e := db.Close(); e != nil {
		t.Fatal(e)
	}
	db = openSynthetic(t, path)
	v, e := db.SchemaVersion()
	if e != nil || v != LatestSchemaVersion() {
		t.Fatal("migration 43 did not apply")
	}
	a, e := db.GetAsset(asset, 1)
	if e != nil || a == nil || a.IPAddress != "192.0.2.20" {
		t.Fatal("upgrade changed existing asset")
	}
	if _, e = db.ImportMalcolm(1, asset, malcolmBytes(t)); e != nil {
		t.Fatal(e)
	}
}

func TestMalcolmDocumentIdentitySeparatesDelimiterCharacters(t *testing.T) {
	db := mustOpen(t)
	asset := networkAsset(t, db, 1, "192.0.2.20")
	b := malcolmBytes(t)
	for _, identity := range [][2]string{{"a|b", "c"}, {"a", "b|c"}} {
		var export map[string]any
		if e := json.Unmarshal(b, &export); e != nil {
			t.Fatal(e)
		}
		hits := export["results"].([]any)
		alert := hits[0].(map[string]any)
		alert["_index"] = identity[0]
		alert["_id"] = identity[1]
		export["results"] = []any{alert}
		export["total"] = map[string]any{"value": 1, "relation": "eq"}
		input, e := json.Marshal(export)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = db.ImportMalcolm(1, asset, input); e != nil {
			t.Fatal(e)
		}
	}
	if n := scalarSynthetic(t, db, `SELECT COUNT(*) FROM findings`); n != 2 {
		t.Fatal("distinct document identities collapsed")
	}
}
