package cmd

import (
	"context"
	"encoding/json"
	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/store"
	"testing"
	"time"
)

func TestAuditInferenceCLIQueriesTenantScopedTask(t *testing.T) {
	out := scopedCommandFixture(t, auditInferenceCmd, map[string]string{"tenant": "default", "task-id": "synthetic-task"})
	db, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	recorder, err := db.NewInferenceRecorder(1)
	if err != nil {
		t.Fatal(err)
	}
	wall := int64(123)
	event := model.InferenceEvent{Version: 1, Kind: "task_finished", TaskID: "synthetic-task", TraceID: "synthetic-trace", TenantID: "1", Timestamp: time.Now().UTC(), Status: "needs_review", TaskWallMS: &wall}
	if err := recorder.RecordInference(context.Background(), event); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if err := runAuditInference(auditInferenceCmd, nil); err != nil {
		t.Fatal(err)
	}
	var summary model.InferenceTaskSummary
	if err := json.Unmarshal(out.Bytes(), &summary); err != nil {
		t.Fatal(err)
	}
	if summary.Outcome != "needs_review" || summary.TaskWallMS == nil || *summary.TaskWallMS != 123 || summary.KnownUsageCalls != 0 {
		t.Fatalf("wrong summary: %+v", summary)
	}
	out.Reset()
	auditInferenceCmd.Flags().Set("tenant", "missing")
	if err := runAuditInference(auditInferenceCmd, nil); err == nil || out.Len() != 0 {
		t.Fatal("unknown tenant query succeeded")
	}
}
