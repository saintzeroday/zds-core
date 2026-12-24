package modelrouter_test

import (
	"context"
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	. "github.com/saintzeroday/zds-core/pkg/modelrouter"
	"github.com/saintzeroday/zds-core/store"
)

func TestXAIResearchSQLiteAccountingAndRecovery(t *testing.T) {
	path := filepath.Join(t.TempDir(), "synthetic-research.sqlite")
	db, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	recorder, err := db.NewInferenceRecorder(1)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	router := XAIStoreTestRouter(t, func(*http.Request) (*http.Response, error) { calls++; return XAIHTTP(200, XAIFixture(t)), nil })
	router.SetInferenceRecorder(recorder)
	ctx := WithInferenceMetadata(context.Background(), InferenceMetadata{TenantID: "1", TaskID: "fixture-store-task", TraceID: "fixture-store-trace"})
	ctx, err = WithClassification(ctx, ClassificationPublic, ClassificationPolicy{ClassificationPublic: {"xai"}})
	if err != nil {
		t.Fatal(err)
	}
	manifest := TaskContextManifest{Version: 1, TaskID: "fixture-store-task", TenantID: "1", Classification: ClassificationPublic, MaxRequestBytes: 2048, MaxOutputTokens: 1000}
	ctx, err = WithTaskContext(ctx, manifest)
	if err != nil {
		t.Fatal(err)
	}
	response, err := router.CompleteResearch(ctx, XAIMessages(), XAIOptions())
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 || response.Research == nil {
		t.Fatal("native route not exercised")
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	summary, err := db.InferenceTaskSummary(context.Background(), 1, "fixture-store-task")
	if err != nil {
		t.Fatal(err)
	}
	if summary.StartedCalls != 1 || summary.FinishedCalls != 1 || summary.UnfinishedCalls != 0 || summary.KnownUsageCalls != 1 || summary.TotalTokens != 15 || summary.KnownEstimateCalls != 0 || summary.CompleteEstimatedUSDMicros != nil || summary.Outcome != "needs_review" {
		t.Fatalf("bad recovered summary: %+v", summary)
	}
	if _, err := db.InferenceTaskSummary(context.Background(), 2, "fixture-store-task"); err == nil {
		t.Fatal("cross-tenant accounting visible")
	}
	events, err := db.ListAuditEvents(1, 10)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(events)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"synthetic-test-key", "synthetic-public-query", "Synthetic public report", "example.com/research", "synthetic-internal-thought"} {
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("body leaked into durable audit: %s", secret)
		}
	}
}
