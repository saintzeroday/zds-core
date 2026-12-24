package web

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/agenthub"
	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/store"
)

func TestResearchFailedAgentMutationDoesNotPush(t *testing.T) {
	for _, action := range []string{"dispatch", "revoke"} {
		t.Run(action, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "synthetic.db")
			db, err := store.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if _, err := db.InsertAgent(&model.Agent{AgentID: "synthetic-agent", TenantID: 1, Status: "active", LastHeartbeat: time.Now()}); err != nil {
				t.Fatal(err)
			}
			sqlDB, err := sql.Open("sqlite", path)
			if err != nil {
				t.Fatal(err)
			}
			trigger := `CREATE TRIGGER fail_mutation BEFORE INSERT ON agent_tasks BEGIN SELECT RAISE(FAIL,'synthetic'); END`
			if action == "revoke" {
				trigger = `CREATE TRIGGER fail_mutation BEFORE UPDATE ON agents BEGIN SELECT RAISE(FAIL,'synthetic'); END`
			}
			_, err = sqlDB.Exec(trigger)
			sqlDB.Close()
			if err != nil {
				t.Fatal(err)
			}
			ch, unregister := agenthub.Default.Register("synthetic-agent")
			defer unregister()
			srv := NewServer(db, "synthetic-key")
			srv.sessions["synthetic-session"] = &webSession{created: time.Now(), tenantID: 1}
			moduleCache.Store(int64(1), map[string]bool{"edr": true})
			t.Cleanup(func() { moduleCache.Delete(int64(1)) })
			values := url.Values{"agent_id": {"synthetic-agent"}, "command": {"scan_ports"}, "csrf_token": {srv.csrfToken("synthetic-session")}}
			req := httptest.NewRequest(http.MethodPost, "http://example.invalid/edr/agents/"+action, strings.NewReader(values.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.AddCookie(&http.Cookie{Name: "zds_web_session", Value: "synthetic-session"})
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusInternalServerError {
				t.Fatalf("status=%d", rec.Code)
			}
			select {
			case msg := <-ch:
				t.Fatalf("failed mutation pushed: %s", msg)
			default:
			}
		})
	}
}

func TestResearchWebAgentDispatchAuthorization(t *testing.T) {
	for _, tc := range []struct {
		name, agentID, command string
		csrf                   bool
		wantTask               bool
		status                 int
	}{
		{"cross-tenant", "foreign-agent", "run_command", true, false, http.StatusNotFound},
		{"missing-agent", "missing-agent", "run_command", true, false, http.StatusNotFound},
		{"unknown-command", "local-agent", "unsupported_action", true, false, http.StatusBadRequest},
		{"missing-csrf", "local-agent", "run_command", false, false, http.StatusForbidden},
		{"scan-ports", "local-agent", "scan_ports", true, true, http.StatusSeeOther},
		{"collect-software", "local-agent", "collect_software", true, true, http.StatusSeeOther},
		{"collect-patches", "local-agent", "collect_patches", true, true, http.StatusSeeOther},
		{"collect-services", "local-agent", "collect_services", true, true, http.StatusSeeOther},
		{"run-command", "local-agent", "run_command", true, true, http.StatusSeeOther},
		{"collect-now", "local-agent", "collect_now", true, true, http.StatusSeeOther},
		{"ad-scan", "local-agent", "ad_scan", true, true, http.StatusSeeOther},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := testDB(t)
			foreign, err := db.InsertTenant(&model.Tenant{Name: "synthetic foreign", Slug: "synthetic-foreign"})
			if err != nil {
				t.Fatal(err)
			}
			for _, agent := range []*model.Agent{{AgentID: "local-agent", TenantID: 1, Status: "active", LastHeartbeat: time.Now()}, {AgentID: "foreign-agent", TenantID: foreign, Status: "active", LastHeartbeat: time.Now()}} {
				if _, err := db.InsertAgent(agent); err != nil {
					t.Fatal(err)
				}
			}
			srv := NewServer(db, "synthetic-key")
			srv.sessions["synthetic-session"] = &webSession{created: time.Now(), tenantID: 1}
			moduleCache.Store(int64(1), map[string]bool{"edr": true})
			t.Cleanup(func() { moduleCache.Delete(int64(1)) })
			values := url.Values{"agent_id": {tc.agentID}, "command": {tc.command}, "params": {"synthetic-not-shell"}}
			if tc.csrf {
				values.Set("csrf_token", srv.csrfToken("synthetic-session"))
			}
			req := httptest.NewRequest(http.MethodPost, "http://example.invalid/edr/agents/dispatch", strings.NewReader(values.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.AddCookie(&http.Cookie{Name: "zds_web_session", Value: "synthetic-session"})
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			tasks, err := db.ListAgentTasks(tc.agentID, 100)
			if err != nil {
				t.Fatal(err)
			}
			if (len(tasks) > 0) != tc.wantTask {
				t.Fatalf("status=%d queued=%d wantTask=%v", rec.Code, len(tasks), tc.wantTask)
			}
			if rec.Code != tc.status {
				t.Fatalf("status=%d want=%d", rec.Code, tc.status)
			}
			if tc.wantTask && (tasks[0].Command != tc.command || tasks[0].Params != "synthetic-not-shell") {
				t.Fatalf("queued task mismatch: %+v", tasks[0])
			}
		})
	}
}

func TestResearchWebAgentRevokeAuthorization(t *testing.T) {
	for _, tc := range []struct {
		name, id string
		csrf     bool
		status   int
		revoked  bool
	}{
		{"cross-tenant", "foreign-agent", true, http.StatusNotFound, false},
		{"missing-agent", "missing-agent", true, http.StatusNotFound, false},
		{"missing-csrf", "local-agent", false, http.StatusForbidden, false},
		{"own-agent", "local-agent", true, http.StatusSeeOther, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := testDB(t)
			foreign, err := db.InsertTenant(&model.Tenant{Name: "synthetic foreign", Slug: "synthetic-foreign"})
			if err != nil {
				t.Fatal(err)
			}
			for _, a := range []*model.Agent{{AgentID: "local-agent", TenantID: 1, Status: "active", LastHeartbeat: time.Now()}, {AgentID: "foreign-agent", TenantID: foreign, Status: "active", LastHeartbeat: time.Now()}} {
				if _, err := db.InsertAgent(a); err != nil {
					t.Fatal(err)
				}
			}
			srv := NewServer(db, "synthetic-key")
			srv.sessions["synthetic-session"] = &webSession{created: time.Now(), tenantID: 1}
			moduleCache.Store(int64(1), map[string]bool{"edr": true})
			t.Cleanup(func() { moduleCache.Delete(int64(1)) })
			values := url.Values{"agent_id": {tc.id}}
			if tc.csrf {
				values.Set("csrf_token", srv.csrfToken("synthetic-session"))
			}
			req := httptest.NewRequest(http.MethodPost, "http://example.invalid/edr/agents/revoke", strings.NewReader(values.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.AddCookie(&http.Cookie{Name: "zds_web_session", Value: "synthetic-session"})
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			agent, err := db.GetAgentByAgentID(tc.id)
			if err != nil {
				t.Fatal(err)
			}
			if agent != nil && (agent.Status == "deregistered") != tc.revoked {
				t.Fatalf("status=%d agent status=%s", rec.Code, agent.Status)
			}
			if rec.Code != tc.status {
				t.Fatalf("status=%d want=%d", rec.Code, tc.status)
			}
		})
	}
}
