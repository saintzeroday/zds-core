package store

import (
	"path/filepath"
	"testing"

	"github.com/saintzeroday/zds-core/model"
)

func TestADIncompleteAssessmentRoundTrip(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "ad-coverage.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	input := &model.ADScanResult{TenantID: 1, ServerAddress: "192.0.2.1", BaseDN: "DC=synthetic", OverallScore: -1, CategoryScores: map[string]int{"infrastructure": -1}, TotalChecks: 2, PassedChecks: 1, FailedChecks: 0, Results: []model.ADCheckResultRow{{CheckID: "known", Category: "infrastructure", Status: "pass"}, {CheckID: "unknown", Category: "infrastructure", Status: "not_assessed", Evidence: "required evidence collection failed"}}}
	id, err := db.InsertADScanResult(input)
	if err != nil {
		t.Fatal(err)
	}
	got, err := db.GetADScanResult(id, 1)
	if err != nil {
		t.Fatal(err)
	}
	if got.NotAssessedChecks != 1 || got.OverallScore != -1 || got.CategoryScores["infrastructure"] != -1 || got.Results[1].Status != "not_assessed" || got.Results[1].Evidence != input.Results[1].Evidence {
		t.Fatal("assessment coverage lost")
	}
	list, err := db.ListADScanResults(1)
	if err != nil || len(list) != 1 || list[0].NotAssessedChecks != 1 {
		t.Fatalf("list coverage lost: %v", err)
	}
	if _, err := db.GetADScanResult(id, 2); err == nil {
		t.Fatal("cross-tenant read succeeded")
	}
}
