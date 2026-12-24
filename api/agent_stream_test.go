package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/agent"
	"github.com/saintzeroday/zds-core/agenthub"
	"github.com/coder/websocket"
)

// TestAgentStreamRoundTrip drives the real server over a real WebSocket: an
// enrolled agent opens its push channel with its own token, and a task pushed
// through the hub arrives intact.
func TestAgentStreamRoundTrip(t *testing.T) {
	db := testDB(t)
	secret := enrollTenant(t, db, "acme")
	srv := NewServer(db, WithAPIKey(testAdminKey))
	a := registerAgent(t, srv, nil, agent.RegistrationRequest{Hostname: "ws", IPAddress: "10.0.0.20", TenantSlug: "acme", EnrollSecret: secret})

	ts := httptest.NewServer(srv)
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/api/v1/agents/" + a.AgentID + "/stream"

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{agentTokenHeader: {a.Token}},
	})
	if err != nil {
		t.Fatalf("dial agent stream: %v", err)
	}
	defer conn.CloseNow()

	want := agent.AgentTask{TaskID: "task-1", Command: "collect_now"}
	msg, _ := json.Marshal(want)
	// the server registers the connection with the hub asynchronously
	deadline := time.Now().Add(3 * time.Second)
	for !agenthub.Default.Push(a.AgentID, msg) {
		if time.Now().After(deadline) {
			t.Fatal("agent never registered with the push hub")
		}
		time.Sleep(10 * time.Millisecond)
	}

	_, data, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("reading pushed task: %v", err)
	}
	var got agent.AgentTask
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if got.TaskID != want.TaskID || got.Command != want.Command {
		t.Errorf("pushed task = %+v, want %+v", got, want)
	}
	conn.Close(websocket.StatusNormalClosure, "")
}

// TestAgentStreamRequiresCredential: the push channel refuses an
// unauthenticated dial and another agent's token.
func TestAgentStreamRequiresCredential(t *testing.T) {
	db := testDB(t)
	secret := enrollTenant(t, db, "acme")
	srv := NewServer(db, WithAPIKey(testAdminKey))
	a := registerAgent(t, srv, nil, agent.RegistrationRequest{Hostname: "a", IPAddress: "10.0.0.21", TenantSlug: "acme", EnrollSecret: secret})
	b := registerAgent(t, srv, nil, agent.RegistrationRequest{Hostname: "b", IPAddress: "10.0.0.22", TenantSlug: "acme", EnrollSecret: secret})

	ts := httptest.NewServer(srv)
	defer ts.Close()
	base := "ws" + strings.TrimPrefix(ts.URL, "http") + "/api/v1/agents/"

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tests := []struct {
		name    string
		agentID string
		header  http.Header
		want    int
	}{
		{"no credential", a.AgentID, nil, http.StatusUnauthorized},
		{"other agent's token", a.AgentID, http.Header{agentTokenHeader: {b.Token}}, http.StatusForbidden},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, resp, err := websocket.Dial(ctx, base+tt.agentID+"/stream", &websocket.DialOptions{HTTPHeader: tt.header})
			if err == nil {
				t.Fatal("dial succeeded, want refusal")
			}
			if resp == nil || resp.StatusCode != tt.want {
				t.Errorf("dial status = %v, want %d", resp, tt.want)
			}
		})
	}
}
