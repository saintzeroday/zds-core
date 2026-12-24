package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/saintzeroday/zds-core/store"
	"github.com/saintzeroday/zds-core/workflow"
)

type localCountingAction struct{ calls atomic.Int64 }

func (a *localCountingAction) Execute(context.Context, workflow.ActionConfig) (*workflow.ActionResult, error) {
	a.calls.Add(1)
	return &workflow.ActionResult{Output: "verified by host"}, nil
}

func TestLocalWorkflowBinding(t *testing.T) {
	for _, tc := range []struct {
		name       string
		configured bool
		tenant     string
		auth       bool
		want       int
		calls      int64
	}{
		{"legacy-no-auth", true, "", false, 403, 0},
		{"unconfigured", false, "", true, 503, 0},
		{"unauthenticated", true, "", false, 401, 0},
		{"other-tenant", true, "2", true, 404, 0},
		{"bound", true, "", true, 200, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, err := store.Open(filepath.Join(t.TempDir(), "test.sqlite"))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			steps, _ := json.Marshal([]workflow.WorkflowStep{{StepNumber: 1, Name: "bounded remediation", Action: "remediate_local_config", Config: map[string]string{"task_id": "local-test"}, OnFailure: "stop"}})
			id, err := db.InsertWorkflow(1, "local-test", "", "manual", "{}", string(steps))
			if err != nil {
				t.Fatal(err)
			}
			action := &localCountingAction{}
			opts := []Option{}
			if tc.name != "legacy-no-auth" {
				opts = append(opts, WithAPIKey("synthetic-api-key"))
			}
			if tc.configured {
				opts = append(opts, WithLocalRemediationWorkflow(1, id, action))
			}
			server := NewServer(db, opts...)
			defer server.Shutdown(context.Background())
			req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/v1/workflows/%d/execute", id), bytes.NewBufferString(`{"event":"manual"}`))
			if tc.auth {
				req.Header.Set("X-API-Key", "synthetic-api-key")
			}
			if tc.tenant != "" {
				req.Header.Set("X-Tenant-ID", tc.tenant)
			}
			response := httptest.NewRecorder()
			server.ServeHTTP(response, req)
			if response.Code != tc.want || action.calls.Load() != tc.calls {
				t.Fatalf("status=%d calls=%d body=%s", response.Code, action.calls.Load(), response.Body.String())
			}
		})
	}
}
