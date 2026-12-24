package main

import (
	"context"
	"encoding/json"
	"log"
	"strings"
	"time"

	"github.com/saintzeroday/zds-core/agent"
	"github.com/coder/websocket"
)

// streamLoop holds a persistent OUTBOUND WebSocket to the server so dispatched
// tasks arrive in real time (no waiting for the poll, no inbound port on this
// host). On any disconnect it reconnects with backoff. The poll loop remains as
// the offline fallback.
func (a *Agent) streamLoop() {
	defer a.wg.Done()
	backoff := time.Second
	for {
		select {
		case <-a.stopCh:
			return
		default:
		}
		if a.state == nil || a.state.AgentID == "" {
			time.Sleep(2 * time.Second)
			continue
		}
		if err := a.runStream(); err != nil {
			log.Printf("[stream] disconnected: %v (retry in %s)", err, backoff)
		}
		select {
		case <-a.stopCh:
			return
		case <-time.After(backoff):
		}
		if backoff < 30*time.Second {
			backoff *= 2
		}
	}
}

// runStream dials the push channel and dispatches tasks until the connection drops.
func (a *Agent) runStream() error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { <-a.stopCh; cancel() }()

	// http(s) -> ws(s); the agent dials out, just like a browser to a web server.
	url := strings.TrimRight(a.cfg.ServerURL, "/") + "/api/v1/agents/" + a.state.AgentID + "/stream"

	httpClient := agentHTTPClient(a.cfg.Insecure, a.cfg.ServerPin, a.clientCert)
	conn, _, err := websocket.Dial(ctx, url, &websocket.DialOptions{
		HTTPClient: httpClient,
		HTTPHeader: a.authHeader(),
	})
	if err != nil {
		return err
	}
	defer conn.CloseNow()
	conn.SetReadLimit(1 << 20)
	log.Printf("[stream] connected — real-time command channel open")

	for {
		_, data, err := conn.Read(ctx)
		if err != nil {
			return err
		}
		var task agent.AgentTask
		if err := json.Unmarshal(data, &task); err != nil {
			log.Printf("[stream] bad task payload: %v", err)
			continue
		}
		log.Printf("[stream] task pushed: %s (%s)", task.Command, task.TaskID)
		go a.executeTask(task)
	}
}
