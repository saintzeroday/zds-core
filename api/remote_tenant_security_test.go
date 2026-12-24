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
	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/remote"
)

func TestRemoteSessionsEnforceTenantAndRole(t *testing.T) {
	db := testDB(t)
	tenant2, err := db.InsertTenant(&model.Tenant{Name: "Other", Slug: "remote-other", EnrollSecret: "test-only"})
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range []*model.Agent{
		{AgentID: "remote-one", TenantID: 1, Hostname: "one", IPAddress: "192.0.2.1", Status: "active"},
		{AgentID: "remote-two", TenantID: tenant2, Hostname: "two", IPAddress: "192.0.2.2", Status: "active"},
		{AgentID: "remote-revoked", TenantID: 1, Hostname: "three", IPAddress: "192.0.2.3", Status: "deregistered"},
	} {
		if _, err := db.InsertAgent(a); err != nil {
			t.Fatal(err)
		}
	}
	srv := NewServer(db)
	t.Cleanup(srv.sessionMgr.Stop)
	makeRequest := func(method, body string, tenant int64, role string) *http.Request {
		r := httptest.NewRequest(method, "/", strings.NewReader(body))
		ctx := context.WithValue(r.Context(), contextKeyTenant, tenant)
		ctx = context.WithValue(ctx, contextKeyUser, &auth.User{Role: role, TenantID: tenant})
		return r.WithContext(ctx)
	}
	request := func(method, body string, tenant int64, role string, handler http.HandlerFunc, id string) *httptest.ResponseRecorder {
		r := makeRequest(method, body, tenant, role)
		if id != "" {
			r.SetPathValue("id", id)
		}
		rec := httptest.NewRecorder()
		handler(rec, r)
		return rec
	}
	body := func(agent string) string {
		return `{"agent_id":"` + agent + `","session_type":"terminal","width":80,"height":24}`
	}
	for _, tc := range []struct {
		agent, role string
		status      int
	}{
		{"remote-two", auth.RoleAnalyst, http.StatusNotFound},
		{"remote-revoked", auth.RoleAnalyst, http.StatusNotFound},
		{"remote-one", auth.RoleViewer, http.StatusForbidden},
	} {
		rec := request(http.MethodPost, body(tc.agent), 1, tc.role, srv.handleCreateRemoteSession, "")
		if rec.Code != tc.status {
			t.Fatalf("create %s as %s: %d %s", tc.agent, tc.role, rec.Code, rec.Body.String())
		}
	}
	for _, malformed := range []string{
		`{"agent_id":"remote-one","Agent_ID":"remote-two","session_type":"terminal","width":80,"height":24}`,
		`{"agent_id":"remote-one","agent_id":"remote-two","session_type":"terminal","width":80,"height":24}`,
		`{"agent_id":"remote-one","session_type":"terminal","width":80,"height":24} {}`,
	} {
		rec := request(http.MethodPost, malformed, 1, auth.RoleAnalyst, srv.handleCreateRemoteSession, "")
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("ambiguous create status %d", rec.Code)
		}
	}
	if len(srv.sessionMgr.ListSessions()) != 0 {
		t.Fatal("unauthorized request created session")
	}
	rec := request(http.MethodPost, body("remote-one"), 1, auth.RoleAnalyst, srv.handleCreateRemoteSession, "")
	if rec.Code != http.StatusCreated {
		t.Fatalf("own create: %d %s", rec.Code, rec.Body.String())
	}
	var created remote.SessionResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	own, err := srv.sessionMgr.GetSession(created.SessionID)
	if err != nil || own.TenantID != 1 {
		t.Fatalf("own tenant: %+v, %v", own, err)
	}
	foreign, err := srv.sessionMgr.CreateSession("remote-two", tenant2, remote.SessionTypeTerminal, 80, 24, 0)
	if err != nil {
		t.Fatal(err)
	}
	rec = request(http.MethodGet, "", 1, auth.RoleViewer, srv.handleListRemoteSessions, "")
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), foreign) || !strings.Contains(rec.Body.String(), created.SessionID) {
		t.Fatalf("list leaked foreign session: %s", rec.Body.String())
	}
	for _, handler := range []http.HandlerFunc{srv.handleGetRemoteSession, srv.handleCloseRemoteSession, srv.handleRemoteSessionWS, srv.handleAgentSessionWS} {
		rec = request(http.MethodGet, "", 1, auth.RoleAnalyst, handler, foreign)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("foreign session status %d: %s", rec.Code, rec.Body.String())
		}
	}
	if _, err := srv.sessionMgr.GetSession(foreign); err != nil {
		t.Fatal("foreign session was removed")
	}
	rec = request(http.MethodPost, "", 1, auth.RoleViewer, srv.handleCloseRemoteSession, created.SessionID)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer close status %d", rec.Code)
	}
	rec = request(http.MethodGet, "", 1, auth.RoleViewer, srv.handleRemoteSessionWS, created.SessionID)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer websocket status %d", rec.Code)
	}
	rec = request(http.MethodGet, "", 1, auth.RoleViewer, srv.handleAgentSessionWS, created.SessionID)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer agent websocket status %d", rec.Code)
	}
	forged := makeRequest(http.MethodGet, "", 1, auth.RoleViewer)
	forged = forged.WithContext(context.WithValue(forged.Context(), contextKeyAgent, "wrong-agent"))
	forged.SetPathValue("id", created.SessionID)
	rec = httptest.NewRecorder()
	srv.handleAgentSessionWS(rec, forged)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("other agent websocket status %d", rec.Code)
	}
	rec = request(http.MethodPost, "", 1, auth.RoleAnalyst, srv.handleCloseRemoteSession, created.SessionID)
	if rec.Code != http.StatusOK {
		t.Fatalf("own close status %d: %s", rec.Code, rec.Body.String())
	}
}

func TestRemoteSessionAuthorizationThroughRouter(t *testing.T) {
	db := testDB(t)
	tenant2, err := db.InsertTenant(&model.Tenant{Name: "Other", Slug: "router-other", EnrollSecret: "test-only"})
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range []*model.Agent{
		{AgentID: "router-own", TenantID: 1, Hostname: "one", IPAddress: "192.0.2.1", Status: "active"},
		{AgentID: "router-other", TenantID: tenant2, Hostname: "two", IPAddress: "192.0.2.2", Status: "active"},
	} {
		if _, err := db.InsertAgent(a); err != nil {
			t.Fatal(err)
		}
	}
	mgr := newMockAuthManager()
	mgr.users[3] = &auth.User{ID: 3, TenantID: 1, Role: auth.RoleAnalyst, Status: auth.StatusActive}
	srv := NewServer(db, WithAuthManager(mgr))
	t.Cleanup(srv.sessionMgr.Stop)
	for _, tc := range []struct {
		user  int64
		agent string
		want  int
	}{
		{2, "router-own", http.StatusForbidden},
		{3, "router-other", http.StatusNotFound},
		{3, "router-own", http.StatusCreated},
	} {
		token, err := auth.GenerateJWT(auth.Claims{UserID: tc.user}, mgr.JWTSecret())
		if err != nil {
			t.Fatal(err)
		}
		body := `{"agent_id":"` + tc.agent + `","session_type":"terminal","width":80,"height":24}`
		r := httptest.NewRequest(http.MethodPost, "/api/v1/remote/sessions", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("X-Tenant-ID", fmt.Sprint(tenant2))
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, r)
		if rec.Code != tc.want {
			t.Fatalf("user %d agent %s: status %d, want %d: %s", tc.user, tc.agent, rec.Code, tc.want, rec.Body.String())
		}
	}
}

func TestViewerCannotLaunchExecutionActions(t *testing.T) {
	srv, mgr := testAuthServer(t)
	token, err := auth.GenerateJWT(auth.Claims{UserID: 2}, mgr.JWTSecret())
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"discover", "scan", "pipeline", "sync/kev", "sync/epss", "sync/nvd", "sync/correlate", "sync/ioc-blocklist"} {
		t.Run(path, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/api/v1/actions/"+path, strings.NewReader(`{}`))
			r.Header.Set("Authorization", "Bearer "+token)
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, r)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("viewer status %d: %s", rec.Code, rec.Body.String())
			}
		})
	}
}
