package remote

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func TestChannelRelay(t *testing.T) {
	sm := NewSessionManager()
	id, err := sm.CreateSession("agent-1", 1, SessionTypeDesktop, 1920, 1080, 60)
	if err != nil {
		t.Fatal(err)
	}

	// Browser sends a key event to the agent.
	keyFrame := Frame{Type: FrameTypeKeyEvent, Payload: []byte(`{"key":"a","down":true}`)}
	if err := sm.RelayBrowserFrame(id, keyFrame); err != nil {
		t.Fatalf("RelayBrowserFrame() = %v", err)
	}

	session, err := sm.GetSession(id)
	if err != nil {
		t.Fatal(err)
	}

	select {
	case got := <-session.BrowserFrames():
		if got.Type != FrameTypeKeyEvent {
			t.Errorf("frame type = %d, want %d", got.Type, FrameTypeKeyEvent)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for browser frame")
	}

	// Agent sends screen data to the browser.
	screenFrame := Frame{Type: FrameTypeScreenData, Payload: []byte("jpeg-data")}
	if err := sm.RelayAgentFrame(id, screenFrame); err != nil {
		t.Fatalf("RelayAgentFrame() = %v", err)
	}

	select {
	case got := <-session.AgentFrames():
		if got.Type != FrameTypeScreenData {
			t.Errorf("frame type = %d, want %d", got.Type, FrameTypeScreenData)
		}
		if string(got.Payload) != "jpeg-data" {
			t.Errorf("payload = %q, want %q", got.Payload, "jpeg-data")
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for agent frame")
	}
}

func TestChannelRelayClosedSession(t *testing.T) {
	sm := NewSessionManager()
	id, err := sm.CreateSession("agent-1", 1, SessionTypeTerminal, 80, 24, 0)
	if err != nil {
		t.Fatal(err)
	}

	if err := sm.CloseSession(id); err != nil {
		t.Fatal(err)
	}

	// After closing, the done channel is closed. With buffered frame channels,
	// the select in RelayBrowserFrame/RelayAgentFrame may non-deterministically
	// pick either the send or the done case. We just verify the session is
	// indeed closed and the done channel signals properly.
	session, _ := sm.GetSession(id)
	select {
	case <-session.Done():
		// expected
	default:
		t.Error("Done() channel not closed after CloseSession")
	}
}

func TestTerminalRelay(t *testing.T) {
	sm := NewSessionManager()
	id, err := sm.CreateSession("agent-1", 1, SessionTypeTerminal, 80, 24, 0)
	if err != nil {
		t.Fatal(err)
	}

	// Browser sends terminal data.
	termFrame := Frame{Type: FrameTypeTermData, Payload: []byte("ls -la\n")}
	if err := sm.RelayBrowserFrame(id, termFrame); err != nil {
		t.Fatalf("RelayBrowserFrame() = %v", err)
	}

	session, _ := sm.GetSession(id)
	select {
	case got := <-session.BrowserFrames():
		if got.Type != FrameTypeTermData {
			t.Errorf("frame type = %d, want %d", got.Type, FrameTypeTermData)
		}
		if string(got.Payload) != "ls -la\n" {
			t.Errorf("payload = %q, want %q", got.Payload, "ls -la\n")
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for terminal frame")
	}

	// Agent sends terminal output back.
	outputFrame := Frame{Type: FrameTypeTermData, Payload: []byte("total 42\ndrwx")}
	if err := sm.RelayAgentFrame(id, outputFrame); err != nil {
		t.Fatalf("RelayAgentFrame() = %v", err)
	}

	select {
	case got := <-session.AgentFrames():
		if got.Type != FrameTypeTermData {
			t.Errorf("frame type = %d, want %d", got.Type, FrameTypeTermData)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for terminal output frame")
	}
}

func TestTerminalResizeHelper(t *testing.T) {
	sm := NewSessionManager()
	id, err := sm.CreateSession("agent-1", 1, SessionTypeTerminal, 80, 24, 0)
	if err != nil {
		t.Fatal(err)
	}
	session, _ := sm.GetSession(id)

	if err := TerminalResize(session, 120, 40); err != nil {
		t.Fatalf("TerminalResize() = %v", err)
	}

	select {
	case got := <-session.BrowserFrames():
		if got.Type != FrameTypeResize {
			t.Errorf("frame type = %d, want %d", got.Type, FrameTypeResize)
		}
		evt, err := UnmarshalResizeEvent(got.Payload)
		if err != nil {
			t.Fatalf("UnmarshalResizeEvent() = %v", err)
		}
		if evt.Width != 120 || evt.Height != 40 {
			t.Errorf("resize = %dx%d, want 120x40", evt.Width, evt.Height)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for resize frame")
	}
}

func TestTerminalResizeNonTerminal(t *testing.T) {
	sm := NewSessionManager()
	id, err := sm.CreateSession("agent-1", 1, SessionTypeDesktop, 1920, 1080, 60)
	if err != nil {
		t.Fatal(err)
	}
	session, _ := sm.GetSession(id)

	if err := TerminalResize(session, 120, 40); err == nil {
		t.Error("TerminalResize on desktop session = nil, want error")
	}
}

func TestIsTerminalSession(t *testing.T) {
	tests := []struct {
		name     string
		sessType string
		want     bool
	}{
		{"terminal", SessionTypeTerminal, true},
		{"desktop", SessionTypeDesktop, false},
		{"file_transfer", SessionTypeFile, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sm := NewSessionManager()
			id, _ := sm.CreateSession("a", 1, tt.sessType, 80, 24, 0)
			s, _ := sm.GetSession(id)
			if got := IsTerminalSession(s); got != tt.want {
				t.Errorf("IsTerminalSession() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestWebSocketBrowserHandler(t *testing.T) {
	sm := NewSessionManager()
	id, err := sm.CreateSession("agent-1", 1, SessionTypeDesktop, 1920, 1080, 60)
	if err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(BrowserHandler(sm, id))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	wsURL := "ws" + srv.URL[4:] // http -> ws
	conn, _, err := websocket.Dial(ctx, wsURL, nil)
	if err != nil {
		t.Fatalf("websocket.Dial() = %v", err)
	}
	defer conn.CloseNow()

	// Send a frame from the browser.
	frame := Frame{Type: FrameTypeKeyEvent, Payload: []byte(`{"key":"b","down":true}`)}
	data, err := EncodeFrameBytes(frame)
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.Write(ctx, websocket.MessageBinary, data); err != nil {
		t.Fatalf("conn.Write() = %v", err)
	}

	// The frame should appear on the session's browserFrames channel.
	session, _ := sm.GetSession(id)
	select {
	case got := <-session.BrowserFrames():
		if got.Type != FrameTypeKeyEvent {
			t.Errorf("frame type = %d, want %d", got.Type, FrameTypeKeyEvent)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for browser frame via WebSocket")
	}

	// Send a frame from the agent side to the browser.
	screenFrame := Frame{Type: FrameTypeScreenData, Payload: []byte("test-screen")}
	if err := sm.RelayAgentFrame(id, screenFrame); err != nil {
		t.Fatal(err)
	}

	// Read it from the WebSocket.
	_, wsData, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("conn.Read() = %v", err)
	}
	if len(wsData) < headerSize {
		t.Fatalf("received data too short: %d bytes", len(wsData))
	}
	if wsData[0] != FrameTypeScreenData {
		t.Errorf("frame type = %d, want %d", wsData[0], FrameTypeScreenData)
	}

	conn.Close(websocket.StatusNormalClosure, "done")
}

func TestWebSocketAgentHandler(t *testing.T) {
	sm := NewSessionManager()
	id, err := sm.CreateSession("agent-1", 1, SessionTypeTerminal, 80, 24, 0)
	if err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(AgentHandler(sm, id))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	wsURL := "ws" + srv.URL[4:]
	conn, _, err := websocket.Dial(ctx, wsURL, nil)
	if err != nil {
		t.Fatalf("websocket.Dial() = %v", err)
	}
	defer conn.CloseNow()

	// Agent sends terminal output.
	frame := Frame{Type: FrameTypeTermData, Payload: []byte("output data")}
	data, err := EncodeFrameBytes(frame)
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.Write(ctx, websocket.MessageBinary, data); err != nil {
		t.Fatalf("conn.Write() = %v", err)
	}

	// Should appear on agentFrames.
	session, _ := sm.GetSession(id)
	select {
	case got := <-session.AgentFrames():
		if got.Type != FrameTypeTermData {
			t.Errorf("frame type = %d, want %d", got.Type, FrameTypeTermData)
		}
		if string(got.Payload) != "output data" {
			t.Errorf("payload = %q, want %q", got.Payload, "output data")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for agent frame via WebSocket")
	}

	// Send a command from browser side to the agent.
	cmdFrame := Frame{Type: FrameTypeTermData, Payload: []byte("pwd\n")}
	if err := sm.RelayBrowserFrame(id, cmdFrame); err != nil {
		t.Fatal(err)
	}

	_, wsData, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("conn.Read() = %v", err)
	}
	if len(wsData) < headerSize {
		t.Fatalf("received data too short: %d bytes", len(wsData))
	}
	if wsData[0] != FrameTypeTermData {
		t.Errorf("frame type = %d, want %d", wsData[0], FrameTypeTermData)
	}

	conn.Close(websocket.StatusNormalClosure, "done")
}

func TestWebSocketSessionNotFound(t *testing.T) {
	sm := NewSessionManager()
	handler := BrowserHandler(sm, "nonexistent")

	req := httptest.NewRequest(http.MethodGet, "/ws", nil)
	rec := httptest.NewRecorder()
	handler(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusNotFound)
	}
}

func TestSessionCloseOnDisconnect(t *testing.T) {
	sm := NewSessionManager()
	id, err := sm.CreateSession("agent-1", 1, SessionTypeDesktop, 1920, 1080, 60)
	if err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(BrowserHandler(sm, id))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	wsURL := "ws" + srv.URL[4:]
	conn, _, err := websocket.Dial(ctx, wsURL, nil)
	if err != nil {
		t.Fatalf("websocket.Dial() = %v", err)
	}

	// Close the connection — this should trigger session close.
	conn.Close(websocket.StatusNormalClosure, "bye")

	// Wait for the handler to process the close.
	time.Sleep(100 * time.Millisecond)

	session, err := sm.GetSession(id)
	if err != nil {
		t.Fatalf("GetSession() = %v", err)
	}
	session.mu.Lock()
	status := session.Status
	session.mu.Unlock()
	if status != StatusClosed {
		t.Errorf("session status = %q, want %q", status, StatusClosed)
	}
}
