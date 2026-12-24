package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/store"
	"github.com/spf13/cobra"
	"os"
	"path/filepath"
	"testing"
)

func scopedCommandFixture(t *testing.T, command *cobra.Command, flags map[string]string) *bytes.Buffer {
	t.Helper()
	oldDB := dbPath
	dbPath = filepath.Join(t.TempDir(), "core.db")
	t.Cleanup(func() { dbPath = oldDB; command.SetOut(nil); command.SetErr(nil) })
	for key, value := range flags {
		flag := command.Flags().Lookup(key)
		old, changed := flag.Value.String(), flag.Changed
		t.Cleanup(func() { _ = flag.Value.Set(old); flag.Changed = changed })
		if err := command.Flags().Set(key, value); err != nil {
			t.Fatal(err)
		}
	}
	var output bytes.Buffer
	command.SetOut(&output)
	command.SetErr(&bytes.Buffer{})
	command.SetContext(context.Background())
	return &output
}

func TestM365EvidenceCLIStoresProvenanceAndUnknownCoverage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "snapshot.json")
	data := `{"schema_version":1,"tenant_id":"11111111-1111-4111-8111-111111111111","collected_at":"2026-09-08T12:00:00Z","datasets":{"security_defaults":{"source":"graph-v1.0","complete":true,"data":{"isEnabled":true}}}}`
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	out := scopedCommandFixture(t, cloudScanM365Cmd, map[string]string{"evidence": path, "json": "true", "tenant": "default", "azure-tenant-id": "", "client-id": "", "client-secret": ""})
	if err := runCloudScanM365(cloudScanM365Cmd, nil); err != nil {
		t.Fatal(err)
	}
	var reported model.M365ScanResult
	if err := json.Unmarshal(out.Bytes(), &reported); err != nil {
		t.Fatal(err)
	}
	if reported.ID <= 0 || reported.OverallScore != -1 || reported.NotAssessedChecks == 0 || reported.EvidenceSource != "offline_export" || reported.EvidenceCollectedAt != "2026-09-08T12:00:00Z" {
		t.Fatalf("lost uncertainty/provenance: %+v", reported)
	}
	db, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	stored, err := db.GetM365ScanResult(reported.ID, 1)
	if err != nil {
		t.Fatal(err)
	}
	if stored.EvidenceSource != reported.EvidenceSource || stored.EvidenceCollectedAt != reported.EvidenceCollectedAt || stored.NotAssessedChecks != reported.NotAssessedChecks {
		t.Fatal("store changed evidence provenance")
	}
	list, err := db.ListM365ScanResults(1)
	if err != nil || len(list) != 1 || list[0].EvidenceCollectedAt != reported.EvidenceCollectedAt {
		t.Fatalf("list lost evidence: %v", err)
	}
	if _, err := db.GetM365ScanResult(reported.ID, 2); err == nil {
		t.Fatal("cross-tenant result exposed")
	}
}

func TestM365EvidenceCLIRejectsMixedModeAndMissingTenant(t *testing.T) {
	path := filepath.Join(t.TempDir(), "snapshot.json")
	os.WriteFile(path, []byte(`{"schema_version":1,"tenant_id":"11111111-1111-4111-8111-111111111111","collected_at":"2026-09-08T12:00:00Z","datasets":{"security_defaults":{"source":"graph-v1.0","complete":true,"data":{"isEnabled":true}}}}`), 0600)
	scopedCommandFixture(t, cloudScanM365Cmd, map[string]string{"evidence": path, "json": "true", "tenant": "missing", "azure-tenant-id": "", "client-id": "synthetic-client", "client-secret": ""})
	if err := runCloudScanM365(cloudScanM365Cmd, nil); err == nil {
		t.Fatal("mixed mode accepted")
	}
	cloudScanM365Cmd.Flags().Set("client-id", "")
	if err := runCloudScanM365(cloudScanM365Cmd, nil); err == nil {
		t.Fatal("missing tenant accepted")
	}
	db, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rows, err := db.ListM365ScanResults(1)
	if err != nil || len(rows) != 0 {
		t.Fatal("failed import persisted assessment")
	}
}
