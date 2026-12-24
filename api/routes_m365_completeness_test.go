package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/saintzeroday/zds-core/model"
	cloudscan "github.com/saintzeroday/zds-core/scanner/cloud"
)

func TestM365IncompleteAssessmentSurvivesStoreAndAPI(t *testing.T) {
	db := testDB(t)
	assessment := cloudscan.RunM365Scan(&cloudscan.M365Config{})
	details, err := json.Marshal(assessment.Results)
	if err != nil {
		t.Fatal(err)
	}
	id, err := db.InsertM365ScanResult(&model.M365ScanResult{TenantID: 1, AzureTenantID: "synthetic-tenant", OverallScore: assessment.OverallScore, CategoryScores: assessment.CategoryScores, TotalChecks: assessment.TotalChecks, PassedChecks: assessment.PassedChecks, FailedChecks: assessment.FailedChecks, ResultsJSON: string(details)})
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(db)
	for _, path := range []string{"/api/v1/cloud/m365/results", fmt.Sprintf("/api/v1/cloud/m365/results/%d", id)} {
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != http.StatusOK {
			t.Fatalf("API status=%d", w.Code)
		}
		var rows []model.M365ScanResult
		if path == "/api/v1/cloud/m365/results" {
			if err := json.Unmarshal(w.Body.Bytes(), &rows); err != nil {
				t.Fatal(err)
			}
		} else {
			var row model.M365ScanResult
			if err := json.Unmarshal(w.Body.Bytes(), &row); err != nil {
				t.Fatal(err)
			}
			rows = []model.M365ScanResult{row}
		}
		if len(rows) != 1 || rows[0].OverallScore != -1 || rows[0].NotAssessedChecks != 18 || rows[0].PassedChecks != 0 || rows[0].FailedChecks != 0 {
			t.Fatalf("incomplete assessment lost through API: %+v", rows)
		}
		var results []cloudscan.M365CheckResultRow
		if err := json.Unmarshal([]byte(rows[0].ResultsJSON), &results); err != nil {
			t.Fatal(err)
		}
		if len(results) != 18 {
			t.Fatalf("lost check evidence: %d", len(results))
		}
		for _, row := range results {
			if row.Status != "not_assessed" || row.Evidence == "" {
				t.Errorf("lost unknown evidence: %+v", row)
			}
		}
	}
}
