package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/agent"
	"github.com/coder/websocket"
)

// TestRunStreamReceivesAndReportsTask runs the agent's real stream client
// against a fake server: the server pushes a task over the WebSocket, the
// agent executes it and posts the result back over HTTP with its token.
func TestRunStreamReceivesAndReportsTask(t *testing.T) {
	const agentID, token = "agent-1", "agent-token-1"
	gotAuth := make(chan string, 1)
	result := make(chan map[string]any, 1)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/agents/"+agentID+"/stream", func(w http.ResponseWriter, r *http.Request) {
		gotAuth <- r.Header.Get("X-Agent-Token")
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.CloseNow()
		task, _ := json.Marshal(agent.AgentTask{TaskID: "t-1", Command: "stream_test_noop"})
		_ = conn.Write(r.Context(), websocket.MessageText, task)
		<-r.Context().Done()
	})
	mux.HandleFunc("POST /api/v1/agents/"+agentID+"/tasks/t-1/result/v2", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		result <- body
		var report agent.TaskResultSubmission
		raw, _ := json.Marshal(body)
		json.Unmarshal(raw, &report)
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(agent.TaskResultResponse{Status: "recorded", TaskID: "t-1", ContentSHA256: agent.TaskResultDigest(report)})
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()

	statePath := filepath.Join(t.TempDir(), "agent-state.json")
	if err := saveState(statePath, &AgentState{AgentID: agentID, Token: token}); err != nil {
		t.Fatal(err)
	}
	a, err := NewAgent(&Config{ServerURL: ts.URL, StateFilePath: statePath})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if a.outbox != nil {
			a.outbox.close()
		}
	})
	done := make(chan error, 1)
	go func() { done <- a.runStream() }()
	defer func() {
		close(a.stopCh)
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("runStream did not stop after stopCh closed")
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	select {
	case h := <-gotAuth:
		if h != token {
			t.Errorf("stream dial X-Agent-Token = %q, want %q", h, token)
		}
	case <-ctx.Done():
		t.Fatal("agent never dialed the stream")
	}
	select {
	case body := <-result:
		// an unknown command is reported as failed — the point is the round trip
		if body["status"] != "failed" {
			t.Errorf("task result status = %v, want failed", body["status"])
		}
	case <-ctx.Done():
		t.Fatal("agent never reported the pushed task's result")
	}
}
