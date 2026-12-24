package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/saintzeroday/zds-core/auth"
	"github.com/saintzeroday/zds-core/workflow"
)

func TestWorkflowTriggerMalformedCannotReachSyntheticAction(t *testing.T) {
	for _, body := range []string{`{"event":"manual"`, `{"event":"a","event":"manual"}`, `{"event":"manual","Event":"manual"}`, `{"event":"manual"} {}`, `{"event":"manual","extra":{"x":1,"x":2}}`, "{\"event\":\"\xff\"}", "\u00a0"} {
		t.Run(fmt.Sprint(len(body)), func(t *testing.T) {
			db := testDB(t)
			steps, _ := json.Marshal([]workflow.WorkflowStep{{StepNumber: 1, Name: "fixture", Action: "remediate_local_config", Config: map[string]string{"task_id": "synthetic"}, OnFailure: "stop"}})
			id, err := db.InsertWorkflow(1, "synthetic", "", "manual", "{}", string(steps))
			if err != nil {
				t.Fatal(err)
			}
			if err = db.UpdateWorkflowEnabled(id, 1, true); err != nil {
				t.Fatal(err)
			}
			action := &localCountingAction{}
			srv := NewServer(db, WithAPIKey("synthetic-key"), WithLocalRemediationWorkflow(1, id, action))
			req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/v1/workflows/%d/execute", id), strings.NewReader(body))
			req.Header.Set("X-API-Key", "synthetic-key")
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, req)
			if w.Code != http.StatusBadRequest {
				t.Errorf("status=%d, want 400", w.Code)
			}
			if action.calls.Load() != 0 {
				t.Errorf("malformed input invoked synthetic action %d times", action.calls.Load())
			}
			rows, err := db.ListExecutions(1)
			if err != nil {
				t.Fatal(err)
			}
			if len(rows) != 0 {
				t.Errorf("malformed input persisted %d executions", len(rows))
			}
		})
	}
}

func TestStagingWorkflowRejectsNonJSONWhitespace(t *testing.T) {
	db := testDB(t)
	id, err := db.InsertWorkflow(1, "synthetic", "", "manual", "{}", "[]")
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(db, WithStagingRoutes(func(_ context.Context, token, kind string) (*auth.User, error) {
		return &auth.User{ID: 1, TenantID: 1, Role: auth.RoleAdmin, Status: auth.StatusActive}, nil
	}, []StagingRoute{{Pattern: "POST /api/v1/workflows/{id}/execute", Kind: "human"}}))
	req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/v1/workflows/%d/execute", id), strings.NewReader("\u00a0"))
	req.Header.Set("Authorization", "Bearer synthetic")
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)
	rows, err := db.ListExecutions(1)
	if err != nil || w.Code != http.StatusBadRequest || len(rows) != 0 {
		t.Fatalf("status=%d executions=%d err=%v", w.Code, len(rows), err)
	}
}

func TestWorkflowTriggerLegacyManualAndAuthorization(t *testing.T) {
	for _, body := range []string{"", " \t\r\n", `null`, `{}`, `{"event":"manual"}`, `{"Event":"manual","extension":true}`} {
		t.Run(fmt.Sprint(len(body)), func(t *testing.T) {
			db := testDB(t)
			steps, _ := json.Marshal([]workflow.WorkflowStep{{StepNumber: 1, Name: "fixture", Action: "remediate_local_config", Config: map[string]string{"task_id": "synthetic"}, OnFailure: "stop"}})
			id, err := db.InsertWorkflow(1, "synthetic", "", "manual", "{}", string(steps))
			if err != nil {
				t.Fatal(err)
			}
			if err = db.UpdateWorkflowEnabled(id, 1, true); err != nil {
				t.Fatal(err)
			}
			action := &localCountingAction{}
			srv := NewServer(db, WithAPIKey("synthetic-key"), WithLocalRemediationWorkflow(1, id, action))
			path := fmt.Sprintf("/api/v1/workflows/%d/execute", id)
			unauthorized := httptest.NewRecorder()
			srv.ServeHTTP(unauthorized, httptest.NewRequest(http.MethodPost, path, strings.NewReader(body)))
			if unauthorized.Code != http.StatusUnauthorized || action.calls.Load() != 0 {
				t.Fatalf("unauthorized status=%d calls=%d", unauthorized.Code, action.calls.Load())
			}
			req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
			req.Header.Set("X-API-Key", "synthetic-key")
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, req)
			if w.Code != http.StatusOK || action.calls.Load() != 1 {
				t.Fatalf("status=%d calls=%d body=%s", w.Code, action.calls.Load(), w.Body.String())
			}
		})
	}
}

func TestWorkflowTriggerKeepsApprovalGate(t *testing.T) {
	db := testDB(t)
	steps, _ := json.Marshal([]workflow.WorkflowStep{{StepNumber: 1, Name: "fixture", Action: "remediate_local_config", RequireApproval: true, Config: map[string]string{"task_id": "synthetic"}, OnFailure: "stop"}})
	id, err := db.InsertWorkflow(1, "synthetic", "", "manual", "{}", string(steps))
	if err != nil {
		t.Fatal(err)
	}
	if err = db.UpdateWorkflowEnabled(id, 1, true); err != nil {
		t.Fatal(err)
	}
	action := &localCountingAction{}
	srv := NewServer(db, WithAPIKey("synthetic-key"), WithLocalRemediationWorkflow(1, id, action))
	req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/v1/workflows/%d/execute", id), strings.NewReader(`{"event":"manual"}`))
	req.Header.Set("X-API-Key", "synthetic-key")
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)
	if w.Code != http.StatusOK || action.calls.Load() != 0 {
		t.Fatalf("status=%d calls=%d body=%s", w.Code, action.calls.Load(), w.Body.String())
	}
	rows, err := db.ListExecutions(1)
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows=%d err=%v", len(rows), err)
	}
}
