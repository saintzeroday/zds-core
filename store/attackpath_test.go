package store

import "testing"

func TestInsertAndGetAnalysisResult(t *testing.T) {
	db := mustOpen(t)

	id, err := db.InsertAnalysisResult(1, `[{"name":"Path-1"}]`, 1, 0, 2, `["web-01"]`, 150)
	if err != nil {
		t.Fatalf("InsertAnalysisResult() error = %v", err)
	}
	if id == 0 {
		t.Error("InsertAnalysisResult() returned id 0, want non-zero")
	}

	got, err := db.GetAnalysisResult(id, 1)
	if err != nil {
		t.Fatalf("GetAnalysisResult(%d) error = %v", id, err)
	}
	if got.TenantID != 1 {
		t.Errorf("GetAnalysisResult().TenantID = %d, want 1", got.TenantID)
	}
	if got.TotalPaths != 1 {
		t.Errorf("GetAnalysisResult().TotalPaths = %d, want 1", got.TotalPaths)
	}
	if got.CriticalPaths != 0 {
		t.Errorf("GetAnalysisResult().CriticalPaths = %d, want 0", got.CriticalPaths)
	}
	if got.AssetsAtRisk != 2 {
		t.Errorf("GetAnalysisResult().AssetsAtRisk = %d, want 2", got.AssetsAtRisk)
	}
	if got.DurationMS != 150 {
		t.Errorf("GetAnalysisResult().DurationMS = %d, want 150", got.DurationMS)
	}
}

func TestGetAnalysisResultNotFound(t *testing.T) {
	db := mustOpen(t)
	_, err := db.GetAnalysisResult(999, 1)
	if err == nil {
		t.Error("GetAnalysisResult(999) error = nil, want error")
	}
}

func TestListAnalysisResults(t *testing.T) {
	db := mustOpen(t)

	_, err := db.InsertAnalysisResult(1, "[]", 0, 0, 0, "[]", 100)
	if err != nil {
		t.Fatalf("InsertAnalysisResult() error = %v", err)
	}
	_, err = db.InsertAnalysisResult(1, "[]", 2, 1, 3, `["entry-1"]`, 200)
	if err != nil {
		t.Fatalf("InsertAnalysisResult() error = %v", err)
	}

	results, err := db.ListAnalysisResults(1)
	if err != nil {
		t.Fatalf("ListAnalysisResults(1) error = %v", err)
	}
	if len(results) != 2 {
		t.Errorf("ListAnalysisResults(1) len = %d, want 2", len(results))
	}
}

func TestListAnalysisResultsEmpty(t *testing.T) {
	db := mustOpen(t)
	results, err := db.ListAnalysisResults(1)
	if err != nil {
		t.Fatalf("ListAnalysisResults(1) error = %v", err)
	}
	if len(results) != 0 {
		t.Errorf("ListAnalysisResults(1) len = %d, want 0", len(results))
	}
}

func TestDeleteAnalysisResult(t *testing.T) {
	db := mustOpen(t)

	id, err := db.InsertAnalysisResult(1, "[]", 0, 0, 0, "[]", 50)
	if err != nil {
		t.Fatalf("InsertAnalysisResult() error = %v", err)
	}

	if err := db.DeleteAnalysisResult(id, 1); err != nil {
		t.Fatalf("DeleteAnalysisResult(%d) error = %v", id, err)
	}

	_, err = db.GetAnalysisResult(id, 1)
	if err == nil {
		t.Error("GetAnalysisResult after delete error = nil, want error")
	}
}

func TestDeleteAnalysisResultNonExistent(t *testing.T) {
	db := mustOpen(t)
	// deleting non-existent row should not error
	if err := db.DeleteAnalysisResult(999, 1); err != nil {
		t.Errorf("DeleteAnalysisResult(999) error = %v, want nil", err)
	}
}

func TestAnalysisResultCoverageRoundTrip(t *testing.T) {
	db := mustOpen(t)
	want := AttackPathCoverage{
		Truncated:         true,
		TruncationReasons: "alternate_route_cap,expansion_limit",
		ReachablePairs:    400,
		CoveredPairs:      390,
		OmittedPairs:      10,
	}
	id, err := db.InsertAnalysisResultWithCoverage(1, "[]", 900, 12, 40, "[]", 75, want)
	if err != nil {
		t.Fatalf("InsertAnalysisResultWithCoverage() error = %v", err)
	}

	got, err := db.GetAnalysisResult(id, 1)
	if err != nil {
		t.Fatalf("GetAnalysisResult(%d) error = %v", id, err)
	}
	if got.AttackPathCoverage != want {
		t.Errorf("GetAnalysisResult().AttackPathCoverage = %+v, want %+v", got.AttackPathCoverage, want)
	}

	list, err := db.ListAnalysisResults(1)
	if err != nil {
		t.Fatalf("ListAnalysisResults() error = %v", err)
	}
	if len(list) != 1 || list[0].AttackPathCoverage != want {
		t.Errorf("ListAnalysisResults() = %+v, want one row with coverage %+v", list, want)
	}
}

func TestAnalysisResultDefaultsNotTruncated(t *testing.T) {
	db := mustOpen(t)
	id, err := db.InsertAnalysisResult(1, "[]", 0, 0, 0, "[]", 10)
	if err != nil {
		t.Fatalf("InsertAnalysisResult() error = %v", err)
	}
	got, err := db.GetAnalysisResult(id, 1)
	if err != nil {
		t.Fatalf("GetAnalysisResult(%d) error = %v", id, err)
	}
	if got.Truncated || got.TruncationReasons != "" {
		t.Errorf("legacy insert coverage = %+v, want zero value", got.AttackPathCoverage)
	}
}
