package cmd

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/store"
)

func TestMalcolmCLIImportAndRequiredScope(t *testing.T) {
	old := dbPath
	dbPath = filepath.Join(t.TempDir(), "core.db")
	t.Cleanup(func() { dbPath = old })
	db, e := store.Open(dbPath)
	if e != nil {
		t.Fatal(e)
	}
	asset, e := db.InsertAsset(&model.Asset{TenantID: 1, Context: "internal", IPAddress: "192.0.2.20"})
	db.Close()
	if e != nil || asset != 1 {
		t.Fatal("seed failed")
	}
	for i := 0; i < 2; i++ {
		c := newMalcolmCommand()
		var out bytes.Buffer
		c.SetOut(&out)
		c.SetErr(&out)
		c.SetArgs([]string{"import", "--tenant", "1", "--asset", "1", "--input", "../connector/malcolm/testdata/documents.json"})
		if e = c.Execute(); e != nil {
			t.Fatal(e)
		}
		var got store.MalcolmImportResult
		if e = json.Unmarshal(out.Bytes(), &got); e != nil {
			t.Fatal(e)
		}
		if got.Documents != 2 || got.Alerts != 1 || got.Duplicate != (i == 1) {
			t.Fatalf("CLI result: %+v", got)
		}
	}
	c := newMalcolmCommand()
	c.SetArgs([]string{"import", "--asset", "1", "--input", "../connector/malcolm/testdata/documents.json"})
	if e = c.Execute(); e == nil {
		t.Fatal("CLI accepted implicit tenant")
	}
}
