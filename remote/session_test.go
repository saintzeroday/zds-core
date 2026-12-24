package remote

import (
	"sync"
	"testing"
	"time"
)

func TestCreateAndGetSession(t *testing.T) {
	m := NewSessionManager()
	id, err := m.CreateSession("agent-1", 1, SessionTypeDesktop, 1920, 1080, 80)
	if err != nil {
		t.Fatalf("CreateSession() error = %v", err)
	}
	if id == "" {
		t.Fatal("CreateSession() returned empty ID")
	}

	s, err := m.GetSession(id)
	if err != nil {
		t.Fatalf("GetSession(%v) error = %v", id, err)
	}
	if s.AgentID != "agent-1" {
		t.Errorf("Session.AgentID = %v, want %v", s.AgentID, "agent-1")
	}
	if s.TenantID != 1 {
		t.Errorf("Session.TenantID = %v, want %v", s.TenantID, 1)
	}
	if s.Type != SessionTypeDesktop {
		t.Errorf("Session.Type = %v, want %v", s.Type, SessionTypeDesktop)
	}
	if s.Status != StatusPending {
		t.Errorf("Session.Status = %v, want %v", s.Status, StatusPending)
	}
	if s.Width != 1920 {
		t.Errorf("Session.Width = %v, want %v", s.Width, 1920)
	}
	if s.Height != 1080 {
		t.Errorf("Session.Height = %v, want %v", s.Height, 1080)
	}
	if s.Quality != 80 {
		t.Errorf("Session.Quality = %v, want %v", s.Quality, 80)
	}
}

func TestGetSessionNotFound(t *testing.T) {
	m := NewSessionManager()
	_, err := m.GetSession("nonexistent")
	if err == nil {
		t.Error("GetSession(nonexistent) got nil error, want error")
	}
}

func TestCloseSession(t *testing.T) {
	m := NewSessionManager()
	id, _ := m.CreateSession("agent-1", 1, SessionTypeTerminal, 80, 24, 0)

	err := m.CloseSession(id)
	if err != nil {
		t.Fatalf("CloseSession(%v) error = %v", id, err)
	}

	s, err := m.GetSession(id)
	if err != nil {
		t.Fatalf("GetSession(%v) after close error = %v", id, err)
	}
	if s.Status != StatusClosed {
		t.Errorf("Session.Status = %v, want %v", s.Status, StatusClosed)
	}
	if s.EndedAt.IsZero() {
		t.Error("Session.EndedAt is zero after close")
	}
}

func TestCloseSessionIdempotent(t *testing.T) {
	m := NewSessionManager()
	id, _ := m.CreateSession("agent-1", 1, SessionTypeTerminal, 80, 24, 0)

	if err := m.CloseSession(id); err != nil {
		t.Fatalf("first CloseSession() error = %v", err)
	}
	// Second close should be a no-op, not an error.
	if err := m.CloseSession(id); err != nil {
		t.Fatalf("second CloseSession() error = %v", err)
	}
}

func TestCloseSessionNotFound(t *testing.T) {
	m := NewSessionManager()
	err := m.CloseSession("nonexistent")
	if err == nil {
		t.Error("CloseSession(nonexistent) got nil error, want error")
	}
}

func TestListSessionsExcludesClosed(t *testing.T) {
	m := NewSessionManager()
	id1, _ := m.CreateSession("agent-1", 1, SessionTypeDesktop, 1920, 1080, 80)
	m.CreateSession("agent-2", 1, SessionTypeTerminal, 80, 24, 0)
	m.CloseSession(id1)

	sessions := m.ListSessions()
	if len(sessions) != 1 {
		t.Fatalf("ListSessions() returned %d sessions, want 1", len(sessions))
	}
	if sessions[0].AgentID != "agent-2" {
		t.Errorf("ListSessions()[0].AgentID = %v, want %v", sessions[0].AgentID, "agent-2")
	}
}

func TestListSessionsEmpty(t *testing.T) {
	m := NewSessionManager()
	sessions := m.ListSessions()
	if len(sessions) != 0 {
		t.Errorf("ListSessions() returned %d sessions, want 0", len(sessions))
	}
}

func TestRemoveSession(t *testing.T) {
	m := NewSessionManager()
	id, _ := m.CreateSession("agent-1", 1, SessionTypeTerminal, 80, 24, 0)
	m.CloseSession(id)
	m.RemoveSession(id)

	_, err := m.GetSession(id)
	if err == nil {
		t.Error("GetSession() after RemoveSession() got nil error, want error")
	}
}

func TestSetStatus(t *testing.T) {
	m := NewSessionManager()
	id, _ := m.CreateSession("agent-1", 1, SessionTypeDesktop, 1920, 1080, 80)

	if err := m.SetStatus(id, StatusActive); err != nil {
		t.Fatalf("SetStatus(active) error = %v", err)
	}
	s, _ := m.GetSession(id)
	s.mu.Lock()
	status := s.Status
	s.mu.Unlock()
	if status != StatusActive {
		t.Errorf("Session.Status = %v, want %v", status, StatusActive)
	}
}

func TestSetStatusOnClosed(t *testing.T) {
	m := NewSessionManager()
	id, _ := m.CreateSession("agent-1", 1, SessionTypeDesktop, 1920, 1080, 80)
	m.CloseSession(id)

	err := m.SetStatus(id, StatusActive)
	if err == nil {
		t.Error("SetStatus() on closed session got nil error, want error")
	}
}

func TestRelayAgentFrame(t *testing.T) {
	m := NewSessionManager()
	id, _ := m.CreateSession("agent-1", 1, SessionTypeDesktop, 1920, 1080, 80)
	s, _ := m.GetSession(id)

	f := Frame{Type: FrameTypeScreenData, Payload: []byte("screen")}
	if err := m.RelayAgentFrame(id, f); err != nil {
		t.Fatalf("RelayAgentFrame() error = %v", err)
	}

	select {
	case got := <-s.AgentFrames():
		if got.Type != f.Type {
			t.Errorf("relayed frame Type = %v, want %v", got.Type, f.Type)
		}
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for agent frame")
	}
}

func TestRelayBrowserFrame(t *testing.T) {
	m := NewSessionManager()
	id, _ := m.CreateSession("agent-1", 1, SessionTypeTerminal, 80, 24, 0)
	s, _ := m.GetSession(id)

	f := Frame{Type: FrameTypeKeyEvent, Payload: []byte(`{"key":"a"}`)}
	if err := m.RelayBrowserFrame(id, f); err != nil {
		t.Fatalf("RelayBrowserFrame() error = %v", err)
	}

	select {
	case got := <-s.BrowserFrames():
		if got.Type != f.Type {
			t.Errorf("relayed frame Type = %v, want %v", got.Type, f.Type)
		}
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for browser frame")
	}
}

func TestRelayFrameOnClosedSession(t *testing.T) {
	m := NewSessionManager()
	id, _ := m.CreateSession("agent-1", 1, SessionTypeDesktop, 1920, 1080, 80)
	m.CloseSession(id)

	f := Frame{Type: FrameTypePing, Payload: []byte("ping")}
	err := m.RelayAgentFrame(id, f)
	if err == nil {
		t.Error("RelayAgentFrame() on closed session got nil error, want error")
	}

	err = m.RelayBrowserFrame(id, f)
	if err == nil {
		t.Error("RelayBrowserFrame() on closed session got nil error, want error")
	}
}

func TestRelayFrameSessionNotFound(t *testing.T) {
	m := NewSessionManager()
	f := Frame{Type: FrameTypePing, Payload: []byte("ping")}

	if err := m.RelayAgentFrame("nope", f); err == nil {
		t.Error("RelayAgentFrame(nonexistent) got nil error, want error")
	}
	if err := m.RelayBrowserFrame("nope", f); err == nil {
		t.Error("RelayBrowserFrame(nonexistent) got nil error, want error")
	}
}

func TestSessionDoneChannel(t *testing.T) {
	m := NewSessionManager()
	id, _ := m.CreateSession("agent-1", 1, SessionTypeTerminal, 80, 24, 0)
	s, _ := m.GetSession(id)

	select {
	case <-s.Done():
		t.Fatal("Done() channel closed before session close")
	default:
		// expected
	}

	m.CloseSession(id)

	select {
	case <-s.Done():
		// expected
	case <-time.After(time.Second):
		t.Fatal("Done() channel not closed after session close")
	}
}

func TestConcurrentAccess(t *testing.T) {
	m := NewSessionManager()
	var wg sync.WaitGroup

	// Concurrently create sessions.
	ids := make([]string, 50)
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			id, err := m.CreateSession("agent", 1, SessionTypeTerminal, 80, 24, 0)
			if err != nil {
				t.Errorf("concurrent CreateSession() error = %v", err)
				return
			}
			ids[idx] = id
		}(i)
	}
	wg.Wait()

	// Concurrently read and close.
	for i := 0; i < 50; i++ {
		wg.Add(2)
		go func(idx int) {
			defer wg.Done()
			m.GetSession(ids[idx])
		}(i)
		go func(idx int) {
			defer wg.Done()
			m.ListSessions()
		}(i)
	}
	wg.Wait()

	// Close all.
	for _, id := range ids {
		if id != "" {
			m.CloseSession(id)
		}
	}

	sessions := m.ListSessions()
	if len(sessions) != 0 {
		t.Errorf("ListSessions() after closing all = %d, want 0", len(sessions))
	}
}

func TestUniqueSessionIDs(t *testing.T) {
	m := NewSessionManager()
	seen := make(map[string]bool)
	for i := 0; i < 100; i++ {
		id, err := m.CreateSession("agent", 1, SessionTypeTerminal, 80, 24, 0)
		if err != nil {
			t.Fatalf("CreateSession() error = %v", err)
		}
		if seen[id] {
			t.Fatalf("duplicate session ID: %v", id)
		}
		seen[id] = true
	}
}
