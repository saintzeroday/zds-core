package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/saintzeroday/zds-core/agent"
	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/store"
	"github.com/google/uuid"
)

func TestVersionedAgentResultsBindIdentityAndAcknowledgement(t *testing.T) {
	db := testDB(t)
	for _, id := range []string{"owner", "other"} {
		if _, err := db.InsertAgent(&model.Agent{AgentID: id, TenantID: 1, Hostname: id, IPAddress: "192.0.2.10", Status: "active"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.SetAgentTokenHash("owner", hashAgentToken("synthetic-token")); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(db, WithAPIKey("synthetic-admin"))
	id := uuid.NewString()
	body := `{"agent_id":"owner","scan_type":"software_inventory","submission_id":"` + id + `","results":[{"name":"fixture","version":"1"}]}`
	for _, tc := range []struct {
		name, path, body, token string
		status                  int
	}{
		{"missing auth", "/api/v1/agents/results/v2", body, "", 401},
		{"wrong owner", "/api/v1/agents/results/v2", strings.Replace(body, `"owner"`, `"other"`, 1), "synthetic-token", 403},
		{"first", "/api/v1/agents/results/v2", body, "synthetic-token", 200},
		{"replay", "/api/v1/agents/results/v2", body, "synthetic-token", 200},
		{"conflict", "/api/v1/agents/results/v2", strings.Replace(body, `"version":"1"`, `"version":"2"`, 1), "synthetic-token", 409},
		{"missing v2 identity", "/api/v1/agents/results/v2", `{"agent_id":"owner","scan_type":"system_info","results":{}}`, "synthetic-token", 400},
		{"ambiguous envelope", "/api/v1/agents/results/v2", strings.Replace(body, `"agent_id":"owner"`, `"agent_id":"owner","Agent_ID":"other"`, 1), "synthetic-token", 400},
		{"trailing document", "/api/v1/agents/results/v2", body + ` {}`, "synthetic-token", 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
			if tc.token != "" {
				r.Header.Set("X-Agent-Token", tc.token)
			}
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, r)
			if w.Code != tc.status {
				t.Fatalf("status=%d want=%d body=%s", w.Code, tc.status, w.Body.String())
			}
			if tc.status == 200 {
				var ack agent.ResultResponse
				if err := json.Unmarshal(w.Body.Bytes(), &ack); err != nil || !ack.Accepted || ack.SubmissionID != id {
					t.Fatalf("unbound ack: %+v %v", ack, err)
				}
			}
		})
	}
	software, err := db.ListSoftwareByTenant(1)
	if err != nil || len(software) != 1 || software[0].Version != "1" {
		t.Fatalf("conflict changed retained batch: %+v %v", software, err)
	}
}

func TestVersionedTaskResultIsTerminalAndContentBound(t *testing.T) {
	db := testDB(t)
	if _, err := db.InsertAgent(&model.Agent{AgentID: "owner", TenantID: 1, Hostname: "fixture", Status: "active"}); err != nil {
		t.Fatal(err)
	}
	if err := db.SetAgentTokenHash("owner", hashAgentToken("synthetic-token")); err != nil {
		t.Fatal(err)
	}
	if err := db.InsertAgentTask(&store.AgentTask{TaskID: "task", AgentID: "owner", Command: "no_execution"}); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(db, WithAPIKey("synthetic-admin"))
	first := agent.TaskResultSubmission{Status: "completed", Result: "retained output"}
	for _, tc := range []struct {
		report agent.TaskResultSubmission
		status int
	}{{first, 200}, {first, 200}, {agent.TaskResultSubmission{Status: "pending"}, 400}, {agent.TaskResultSubmission{Status: "failed", Result: "replacement"}, 409}} {
		raw, _ := json.Marshal(tc.report)
		r := httptest.NewRequest(http.MethodPost, "/api/v1/agents/owner/tasks/task/result/v2", strings.NewReader(string(raw)))
		r.Header.Set("X-Agent-Token", "synthetic-token")
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, r)
		if w.Code != tc.status {
			t.Fatalf("status=%d want=%d", w.Code, tc.status)
		}
		if tc.status == 200 {
			var ack agent.TaskResultResponse
			if err := json.Unmarshal(w.Body.Bytes(), &ack); err != nil || ack.TaskID != "task" || ack.ContentSHA256 != agent.TaskResultDigest(tc.report) {
				t.Fatalf("unbound ack: %+v %v", ack, err)
			}
		}
	}
}
