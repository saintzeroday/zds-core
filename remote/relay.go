// relay.go implements the WebSocket relay that bridges browser and agent connections.
//
// Data flow:
//   Browser -> WebSocket -> browserReadLoop -> browserFrames channel -> agentWriteLoop -> Agent WebSocket
//   Agent -> WebSocket -> agentReadLoop -> agentFrames channel -> browserWriteLoop -> Browser WebSocket
//
// Each handler (BrowserHandler, AgentHandler) spawns two goroutines: a read loop
// and a write loop. They share a context so either direction can trigger cleanup.
// The WaitGroup ensures both goroutines finish before the session is closed.
//
// Keep-alive: both write loops send WebSocket pings every 30 seconds to detect
// dead connections through firewalls and load balancers.
//
// Frame validation: undersized frames (< headerSize bytes) are logged and dropped
// rather than causing connection closure, to be resilient to partial writes.
package remote

import (
	"context"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/coder/websocket"
)

const (
	// pingInterval is how often to send pings to keep the connection alive.
	pingInterval = 30 * time.Second

	// readLimit is the maximum WebSocket message size (matches MaxPayloadSize + header).
	readLimit = MaxPayloadSize + headerSize
)

// BrowserHandler handles the browser-side WebSocket connection.
// Browser connects to /api/v1/remote/sessions/{id}/ws
// It reads frames from the browser (keyboard, mouse, terminal input)
// and writes frames to the browser (screen data, terminal output).
func BrowserHandler(sm *SessionManager, sessionID string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		session, err := sm.GetSession(sessionID)
		if err != nil {
			http.Error(w, "session not found", http.StatusNotFound)
			return
		}

		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
			// Origin checking enabled (InsecureSkipVerify defaults to false).
			// The browser must send a matching Origin header.
		})
		if err != nil {
			log.Printf("[remote] browser ws accept: %v", err)
			return
		}
		conn.SetReadLimit(readLimit)
		defer conn.CloseNow()

		if err := sm.SetStatus(sessionID, StatusActive); err != nil {
			log.Printf("[remote] set status active: %v", err)
			conn.Close(websocket.StatusInternalError, "session error")
			return
		}

		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()

		var wg sync.WaitGroup
		wg.Add(2)

		// Read from browser WebSocket -> send to agent via browserFrames channel.
		go func() {
			defer wg.Done()
			defer cancel()
			browserReadLoop(ctx, conn, sm, sessionID)
		}()

		// Read from agentFrames channel -> write to browser WebSocket.
		go func() {
			defer wg.Done()
			defer cancel()
			browserWriteLoop(ctx, conn, session)
		}()

		wg.Wait()
		sm.CloseSession(sessionID)
		conn.Close(websocket.StatusNormalClosure, "session ended")
	}
}

// AgentHandler handles the agent-side WebSocket connection.
// Agent connects to /api/v1/remote/agent-ws/{id}
// It reads frames from the agent (screen captures, terminal output)
// and writes frames to the agent (keyboard, mouse, terminal input).
func AgentHandler(sm *SessionManager, sessionID string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		session, err := sm.GetSession(sessionID)
		if err != nil {
			http.Error(w, "session not found", http.StatusNotFound)
			return
		}

		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
			// Origin checking enabled (InsecureSkipVerify defaults to false).
			// Agent connections are already authenticated via API key.
		})
		if err != nil {
			log.Printf("[remote] agent ws accept: %v", err)
			return
		}
		conn.SetReadLimit(readLimit)
		defer conn.CloseNow()

		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()

		var wg sync.WaitGroup
		wg.Add(2)

		// Read from agent WebSocket -> send to browser via agentFrames channel.
		go func() {
			defer wg.Done()
			defer cancel()
			agentReadLoop(ctx, conn, sm, sessionID)
		}()

		// Read from browserFrames channel -> write to agent WebSocket.
		go func() {
			defer wg.Done()
			defer cancel()
			agentWriteLoop(ctx, conn, session)
		}()

		wg.Wait()
		sm.CloseSession(sessionID)
		conn.Close(websocket.StatusNormalClosure, "session ended")
	}
}

// browserReadLoop reads binary frames from the browser WebSocket and relays
// them to the agent through the session's browserFrames channel.
func browserReadLoop(ctx context.Context, conn *websocket.Conn, sm *SessionManager, sessionID string) {
	for {
		_, data, err := conn.Read(ctx)
		if err != nil {
			if websocket.CloseStatus(err) == websocket.StatusNormalClosure {
				log.Printf("[remote] browser disconnected normally: %s", sessionID)
			} else {
				log.Printf("[remote] browser read error: %v", err)
			}
			return
		}
		if len(data) < headerSize {
			log.Printf("[remote] browser sent undersized frame: %d bytes", len(data))
			continue
		}
		frame := Frame{
			Type:    data[0],
			Payload: data[headerSize:],
		}
		if err := sm.RelayBrowserFrame(sessionID, frame); err != nil {
			log.Printf("[remote] relay browser frame: %v", err)
			return
		}
	}
}

// browserWriteLoop reads frames from the agentFrames channel and writes
// them to the browser WebSocket.
func browserWriteLoop(ctx context.Context, conn *websocket.Conn, session *Session) {
	ticker := time.NewTicker(pingInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-session.Done():
			return
		case frame := <-session.AgentFrames():
			data, err := EncodeFrameBytes(frame)
			if err != nil {
				log.Printf("[remote] encode frame for browser: %v", err)
				continue
			}
			if err := conn.Write(ctx, websocket.MessageBinary, data); err != nil {
				log.Printf("[remote] browser write: %v", err)
				return
			}
		case <-ticker.C:
			if err := conn.Ping(ctx); err != nil {
				log.Printf("[remote] browser ping: %v", err)
				return
			}
		}
	}
}

// agentReadLoop reads binary frames from the agent WebSocket and relays
// them to the browser through the session's agentFrames channel.
func agentReadLoop(ctx context.Context, conn *websocket.Conn, sm *SessionManager, sessionID string) {
	for {
		_, data, err := conn.Read(ctx)
		if err != nil {
			if websocket.CloseStatus(err) == websocket.StatusNormalClosure {
				log.Printf("[remote] agent disconnected normally: %s", sessionID)
			} else {
				log.Printf("[remote] agent read error: %v", err)
			}
			return
		}
		if len(data) < headerSize {
			log.Printf("[remote] agent sent undersized frame: %d bytes", len(data))
			continue
		}
		frame := Frame{
			Type:    data[0],
			Payload: data[headerSize:],
		}
		if err := sm.RelayAgentFrame(sessionID, frame); err != nil {
			log.Printf("[remote] relay agent frame: %v", err)
			return
		}
	}
}

// agentWriteLoop reads frames from the browserFrames channel and writes
// them to the agent WebSocket.
func agentWriteLoop(ctx context.Context, conn *websocket.Conn, session *Session) {
	ticker := time.NewTicker(pingInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-session.Done():
			return
		case frame := <-session.BrowserFrames():
			data, err := EncodeFrameBytes(frame)
			if err != nil {
				log.Printf("[remote] encode frame for agent: %v", err)
				continue
			}
			if err := conn.Write(ctx, websocket.MessageBinary, data); err != nil {
				log.Printf("[remote] agent write: %v", err)
				return
			}
		case <-ticker.C:
			if err := conn.Ping(ctx); err != nil {
				log.Printf("[remote] agent ping: %v", err)
				return
			}
		}
	}
}
