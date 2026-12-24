package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/saintzeroday/zds-core/agent"
	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/store"
)

const testAdminKey = "test-secret-key"

func agentReq(t *testing.T, srv *Server, method, path string, body any, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)
	return w
}

// enrollTenant creates a tenant with an enrollment secret and returns its slug and secret.
func enrollTenant(t *testing.T, db *store.DB, slug string) string {
	t.Helper()
	tn := &model.Tenant{Name: slug, Slug: slug}
	if _, err := db.InsertTenant(tn); err != nil {
		t.Fatal(err)
	}
	return tn.EnrollSecret
}

func registerAgent(t *testing.T, srv *Server, headers map[string]string, req agent.RegistrationRequest) agent.RegistrationResponse {
	t.Helper()
	w := agentReq(t, srv, "POST", "/api/v1/agents/register", req, headers)
	if w.Code != http.StatusCreated {
		t.Fatalf("register status = %d, want %d: %s", w.Code, http.StatusCreated, w.Body.String())
	}
	var resp agent.RegistrationResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestAgentEnrollsWithSecretOnly(t *testing.T) {
	db := testDB(t)
	secret := enrollTenant(t, db, "acme")
	srv := NewServer(db, WithAPIKey(testAdminKey))

	resp := registerAgent(t, srv, nil, agent.RegistrationRequest{
		Hostname: "ws1", IPAddress: "10.0.0.1", TenantSlug: "acme", EnrollSecret: secret,
	})
	if resp.Token == "" {
		t.Fatal("registration returned no token")
	}

	// the agent's own token authenticates its heartbeat — no admin key
	w := agentReq(t, srv, "POST", "/api/v1/agents/heartbeat",
		agent.HeartbeatRequest{AgentID: resp.AgentID, Status: "healthy"},
		map[string]string{agentTokenHeader: resp.Token})
	if w.Code != http.StatusOK {
		t.Errorf("heartbeat with agent token status = %d, want 200: %s", w.Code, w.Body.String())
	}
}

func TestAgentEnrollWithoutKeyRejected(t *testing.T) {
	db := testDB(t)
	enrollTenant(t, db, "acme")
	srv := NewServer(db, WithAPIKey(testAdminKey))

	tests := []struct {
		name string
		req  agent.RegistrationRequest
		want int
	}{
		// the default tenant has no enrollment secret, so no-key enrollment is refused
		{"default tenant, no secret", agent.RegistrationRequest{Hostname: "h", IPAddress: "10.0.0.2"}, http.StatusUnauthorized},
		{"wrong secret", agent.RegistrationRequest{Hostname: "h", IPAddress: "10.0.0.2", TenantSlug: "acme", EnrollSecret: "nope"}, http.StatusForbidden},
		{"missing secret", agent.RegistrationRequest{Hostname: "h", IPAddress: "10.0.0.2", TenantSlug: "acme"}, http.StatusForbidden},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if w := agentReq(t, srv, "POST", "/api/v1/agents/register", tt.req, nil); w.Code != tt.want {
				t.Errorf("status = %d, want %d: %s", w.Code, tt.want, w.Body.String())
			}
		})
	}
}

func TestAgentTokenScopedToOwnAgent(t *testing.T) {
	db := testDB(t)
	secret := enrollTenant(t, db, "acme")
	srv := NewServer(db, WithAPIKey(testAdminKey))
	a := registerAgent(t, srv, nil, agent.RegistrationRequest{Hostname: "a", IPAddress: "10.0.0.3", TenantSlug: "acme", EnrollSecret: secret})
	b := registerAgent(t, srv, nil, agent.RegistrationRequest{Hostname: "b", IPAddress: "10.0.0.4", TenantSlug: "acme", EnrollSecret: secret})
	tokA := map[string]string{agentTokenHeader: a.Token}

	if w := agentReq(t, srv, "POST", "/api/v1/agents/heartbeat", agent.HeartbeatRequest{AgentID: b.AgentID}, tokA); w.Code != http.StatusForbidden {
		t.Errorf("A heartbeat as B status = %d, want 403", w.Code)
	}
	if w := agentReq(t, srv, "GET", "/api/v1/agents/"+b.AgentID+"/tasks", nil, tokA); w.Code != http.StatusForbidden {
		t.Errorf("A polling B's tasks status = %d, want 403", w.Code)
	}
	if w := agentReq(t, srv, "GET", "/api/v1/agents/"+a.AgentID+"/tasks", nil, tokA); w.Code != http.StatusOK {
		t.Errorf("A polling own tasks status = %d, want 200: %s", w.Code, w.Body.String())
	}
}

func TestAgentTokenCannotReachAdminRoutes(t *testing.T) {
	db := testDB(t)
	secret := enrollTenant(t, db, "acme")
	srv := NewServer(db, WithAPIKey(testAdminKey))
	a := registerAgent(t, srv, nil, agent.RegistrationRequest{Hostname: "a", IPAddress: "10.0.0.5", TenantSlug: "acme", EnrollSecret: secret})
	tok := map[string]string{agentTokenHeader: a.Token}

	for _, path := range []string{"/api/v1/agents", "/api/v1/assets", "/api/v1/findings"} {
		if w := agentReq(t, srv, "GET", path, nil, tok); w.Code != http.StatusUnauthorized {
			t.Errorf("GET %s with agent token status = %d, want 401", path, w.Code)
		}
	}
	w := agentReq(t, srv, "POST", "/api/v1/agents/"+a.AgentID+"/tasks", map[string]string{"command": "whoami"}, tok)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("agent dispatching a task with its token status = %d, want 401", w.Code)
	}
}

func TestRevokedAgentTokenOnlyReachesHeartbeat(t *testing.T) {
	db := testDB(t)
	secret := enrollTenant(t, db, "acme")
	srv := NewServer(db, WithAPIKey(testAdminKey))
	a := registerAgent(t, srv, nil, agent.RegistrationRequest{Hostname: "a", IPAddress: "10.0.0.6", TenantSlug: "acme", EnrollSecret: secret})
	if err := db.DeregisterAgent(a.AgentID); err != nil {
		t.Fatal(err)
	}
	tok := map[string]string{agentTokenHeader: a.Token}

	if w := agentReq(t, srv, "GET", "/api/v1/agents/"+a.AgentID+"/tasks", nil, tok); w.Code != http.StatusUnauthorized {
		t.Errorf("revoked agent polling tasks status = %d, want 401", w.Code)
	}
	w := agentReq(t, srv, "POST", "/api/v1/agents/heartbeat", agent.HeartbeatRequest{AgentID: a.AgentID}, tok)
	var hb agent.HeartbeatResponse
	_ = json.Unmarshal(w.Body.Bytes(), &hb)
	if w.Code != http.StatusOK || len(hb.Commands) == 0 || hb.Commands[0] != "deregister" {
		t.Errorf("revoked heartbeat = %d %+v, want 200 with deregister command", w.Code, hb)
	}
}

func TestInvalidAgentTokenRejected(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db, WithAPIKey(testAdminKey))
	w := agentReq(t, srv, "POST", "/api/v1/agents/heartbeat", agent.HeartbeatRequest{AgentID: "x"},
		map[string]string{agentTokenHeader: "not-a-real-token"})
	if w.Code != http.StatusUnauthorized {
		t.Errorf("heartbeat with bogus token status = %d, want 401", w.Code)
	}
}

func TestAdminKeyAgentStillWorks(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db, WithAPIKey(testAdminKey))
	admin := map[string]string{"X-API-Key": testAdminKey}
	a := registerAgent(t, srv, admin, agent.RegistrationRequest{Hostname: "legacy", IPAddress: "10.0.0.7"})
	w := agentReq(t, srv, "POST", "/api/v1/agents/heartbeat", agent.HeartbeatRequest{AgentID: a.AgentID}, admin)
	if w.Code != http.StatusOK {
		t.Errorf("legacy admin-key heartbeat status = %d, want 200: %s", w.Code, w.Body.String())
	}
}

func TestPreTokenAgentFallsBackToAPIKey(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db, WithAPIKey(testAdminKey))
	admin := map[string]string{"X-API-Key": testAdminKey}
	a := registerAgent(t, srv, admin, agent.RegistrationRequest{Hostname: "old", IPAddress: "10.0.0.8"})
	// simulate an agent enrolled before token hashes were stored
	if err := db.SetAgentTokenHash(a.AgentID, ""); err != nil {
		t.Fatal(err)
	}
	h := map[string]string{"X-API-Key": testAdminKey, agentTokenHeader: a.Token}
	if w := agentReq(t, srv, "POST", "/api/v1/agents/heartbeat", agent.HeartbeatRequest{AgentID: a.AgentID}, h); w.Code != http.StatusOK {
		t.Errorf("pre-token agent heartbeat status = %d, want 200: %s", w.Code, w.Body.String())
	}
}
