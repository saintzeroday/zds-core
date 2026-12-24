package api

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/saintzeroday/zds-core/auth"
	"github.com/saintzeroday/zds-core/model"
)

func TestAgentDispatchMalformedDoesNotQueue(t *testing.T) {
	bodies := []string{`{"command":"collect_now","command":"run_command","params":"synthetic"}`, `{"command":"collect_now","Command":"run_command"}`, `{"command":"collect_now","params":"a","Params":"b"}`, `{"command":"collect_now"} {}`, `{"command":"collect_now","extension":{"a":1,"a":2}}`, "{\"command\":\"collect_now\",\"params\":\"\xff\"}"}
	for i, body := range bodies {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			db := testDB(t)
			if _, err := db.InsertAgent(&model.Agent{AgentID: "synthetic-agent", TenantID: 1, Hostname: "fixture", Status: "active"}); err != nil {
				t.Fatal(err)
			}
			srv := NewServer(db, WithAPIKey("synthetic-key"))
			req := httptest.NewRequest(http.MethodPost, "/api/v1/agents/synthetic-agent/tasks", strings.NewReader(body))
			req.Header.Set("X-API-Key", "synthetic-key")
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, req)
			if w.Code != http.StatusBadRequest {
				t.Errorf("status=%d, want 400", w.Code)
			}
			tasks, err := db.ListAgentTasks("synthetic-agent", 100)
			if err != nil {
				t.Fatal(err)
			}
			if len(tasks) != 0 {
				t.Errorf("malformed request queued %d task(s)", len(tasks))
			}
		})
	}
}

func TestAgentDispatchViewerCannotQueue(t *testing.T) {
	db := testDB(t)
	if _, err := db.InsertAgent(&model.Agent{AgentID: "synthetic-agent", TenantID: 1, Hostname: "fixture", Status: "active"}); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(db)
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"command":"collect_now"}`))
	req.SetPathValue("id", "synthetic-agent")
	req = req.WithContext(context.WithValue(req.Context(), contextKeyUser, &auth.User{Role: auth.RoleViewer, TenantID: 1}))
	w := httptest.NewRecorder()
	srv.requireRole(auth.RoleAnalyst, srv.handleDispatchAgentTask)(w, req)
	tasks, err := db.ListAgentTasks("synthetic-agent", 100)
	if err != nil || w.Code != http.StatusForbidden || len(tasks) != 0 {
		t.Fatalf("status=%d tasks=%d err=%v", w.Code, len(tasks), err)
	}
}

func TestAgentDispatchValidAndAuthorizationRemainSeparate(t *testing.T) {
	db := testDB(t)
	if _, err := db.InsertAgent(&model.Agent{AgentID: "synthetic-agent", TenantID: 1, Hostname: "fixture", Status: "active"}); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(db, WithAPIKey("synthetic-key"))
	path := "/api/v1/agents/synthetic-agent/tasks"
	body := `{"Command":"collect_now","Params":"opaque synthetic","extension":true}`
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, httptest.NewRequest(http.MethodPost, path, strings.NewReader(body)))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("unauthorized status=%d", w.Code)
	}
	tasks, err := db.ListAgentTasks("synthetic-agent", 100)
	if err != nil || len(tasks) != 0 {
		t.Fatalf("unauthorized tasks=%d err=%v", len(tasks), err)
	}
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("X-API-Key", "synthetic-key")
	w = httptest.NewRecorder()
	srv.ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("valid status=%d body=%s", w.Code, w.Body.String())
	}
	tasks, err = db.ListAgentTasks("synthetic-agent", 100)
	if err != nil || len(tasks) != 1 || tasks[0].Command != "collect_now" || tasks[0].Params != "opaque synthetic" {
		t.Fatalf("tasks=%+v err=%v", tasks, err)
	}
}
