// session.go manages the lifecycle of remote desktop/terminal sessions.
//
// Session lifecycle: pending -> active -> closed
//   - pending: session created, waiting for both browser and agent to connect
//   - active: both sides connected, frames being relayed
//   - closed: session ended, channels closed, reaper will clean up after TTL
//
// Memory management: the SessionManager runs a background reaper goroutine that
// removes closed sessions after 5 minutes (sessionTTL). This prevents unbounded
// memory growth from accumulated sessions.
//
// Channel architecture: each session has two buffered channels (256 frames each):
//   - agentFrames: agent writes, browser reads (screen data, terminal output)
//   - browserFrames: browser writes, agent reads (keyboard, mouse, terminal input)
//
// The done channel is closed when the session ends, unblocking any goroutines
// waiting on frame delivery. RelayAgentFrame/RelayBrowserFrame use select with
// the done channel to prevent goroutine leaks on closed sessions.
//
// GOTCHA: Session.mu protects status changes. SessionManager.mu protects the
// sessions map. These are separate locks -- always lock SessionManager.mu first
// if you need both, but current code avoids holding both simultaneously.
package remote

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"
)

// Session status values.
const (
	StatusPending = "pending"
	StatusActive  = "active"
	StatusPaused  = "paused"
	StatusClosed  = "closed"
)

// Channel buffer size for frame relay.
const frameBufferSize = 256

// Session tracks a single remote session.
type Session struct {
	ID        string
	AgentID   string
	TenantID  int64
	Type      string
	Status    string
	Width     int
	Height    int
	Quality   int
	StartedAt time.Time
	EndedAt   time.Time

	mu            sync.Mutex
	agentFrames   chan Frame
	browserFrames chan Frame
	done          chan struct{}
}

// sessionTTL is how long a closed session stays in memory before being reaped.
const sessionTTL = 5 * time.Minute

// sessionReapInterval is how often the reaper runs.
const sessionReapInterval = 1 * time.Minute

// SessionManager manages active remote sessions.
type SessionManager struct {
	mu       sync.RWMutex
	sessions map[string]*Session
	stopCh   chan struct{}
}

// NewSessionManager creates a new session manager with a background reaper
// that removes closed sessions after sessionTTL to prevent memory leaks.
func NewSessionManager() *SessionManager {
	m := &SessionManager{
		sessions: make(map[string]*Session),
		stopCh:   make(chan struct{}),
	}
	go m.reapLoop()
	return m
}

// Stop stops the background reaper.
func (m *SessionManager) Stop() {
	close(m.stopCh)
}

// reapLoop periodically removes closed sessions that have exceeded sessionTTL.
func (m *SessionManager) reapLoop() {
	ticker := time.NewTicker(sessionReapInterval)
	defer ticker.Stop()
	for {
		select {
		case <-m.stopCh:
			return
		case <-ticker.C:
			m.reapClosed()
		}
	}
}

func (m *SessionManager) reapClosed() {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	for id, s := range m.sessions {
		s.mu.Lock()
		closed := s.Status == StatusClosed
		endedAt := s.EndedAt
		s.mu.Unlock()
		if closed && !endedAt.IsZero() && now.Sub(endedAt) > sessionTTL {
			delete(m.sessions, id)
		}
	}
}

// CreateSession creates a new session and returns its ID.
func (m *SessionManager) CreateSession(agentID string, tenantID int64, sessionType string, width, height, quality int) (string, error) {
	id := generateSessionID()

	s := &Session{
		ID:            id,
		AgentID:       agentID,
		TenantID:      tenantID,
		Type:          sessionType,
		Status:        StatusPending,
		Width:         width,
		Height:        height,
		Quality:       quality,
		StartedAt:     time.Now(),
		agentFrames:   make(chan Frame, frameBufferSize),
		browserFrames: make(chan Frame, frameBufferSize),
		done:          make(chan struct{}),
	}

	m.mu.Lock()
	m.sessions[id] = s
	m.mu.Unlock()

	return id, nil
}

// GetSession returns a session by ID.
func (m *SessionManager) GetSession(id string) (*Session, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	s, ok := m.sessions[id]
	if !ok {
		return nil, fmt.Errorf("session %q not found", id)
	}
	return s, nil
}

// CloseSession closes a session and cleans up resources.
func (m *SessionManager) CloseSession(id string) error {
	m.mu.Lock()
	s, ok := m.sessions[id]
	if !ok {
		m.mu.Unlock()
		return fmt.Errorf("session %q not found", id)
	}
	m.mu.Unlock()

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.Status == StatusClosed {
		return nil
	}
	s.Status = StatusClosed
	s.EndedAt = time.Now()
	close(s.done)

	return nil
}

// RemoveSession removes a closed session from the manager.
func (m *SessionManager) RemoveSession(id string) {
	m.mu.Lock()
	delete(m.sessions, id)
	m.mu.Unlock()
}

// ListSessions returns all sessions that are not closed.
func (m *SessionManager) ListSessions() []*Session {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var result []*Session
	for _, s := range m.sessions {
		s.mu.Lock()
		status := s.Status
		s.mu.Unlock()
		if status != StatusClosed {
			result = append(result, s)
		}
	}
	return result
}

// SetStatus updates the status of a session.
func (m *SessionManager) SetStatus(id, status string) error {
	s, err := m.GetSession(id)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Status == StatusClosed {
		return errors.New("session is closed")
	}
	s.Status = status
	return nil
}

// RelayAgentFrame sends a frame from the agent to the browser.
// Returns an error if the session is closed.
func (m *SessionManager) RelayAgentFrame(id string, f Frame) error {
	s, err := m.GetSession(id)
	if err != nil {
		return err
	}
	s.mu.Lock()
	closed := s.Status == StatusClosed
	s.mu.Unlock()
	if closed {
		return errors.New("session is closed")
	}
	select {
	case s.agentFrames <- f:
		return nil
	case <-s.done:
		return errors.New("session is closed")
	}
}

// RelayBrowserFrame sends a frame from the browser to the agent.
// Returns an error if the session is closed.
func (m *SessionManager) RelayBrowserFrame(id string, f Frame) error {
	s, err := m.GetSession(id)
	if err != nil {
		return err
	}
	s.mu.Lock()
	closed := s.Status == StatusClosed
	s.mu.Unlock()
	if closed {
		return errors.New("session is closed")
	}
	select {
	case s.browserFrames <- f:
		return nil
	case <-s.done:
		return errors.New("session is closed")
	}
}

// AgentFrames returns the channel for reading frames destined for the browser.
// The agent WebSocket handler reads from this channel.
func (s *Session) AgentFrames() <-chan Frame {
	return s.agentFrames
}

// BrowserFrames returns the channel for reading frames destined for the agent.
// The browser WebSocket handler reads from this channel.
func (s *Session) BrowserFrames() <-chan Frame {
	return s.browserFrames
}

// Done returns a channel that is closed when the session ends.
func (s *Session) Done() <-chan struct{} {
	return s.done
}

// generateSessionID creates a UUID v4 using crypto/rand.
// SECURITY: Uses crypto/rand (not math/rand) for unpredictable session IDs.
// The UUID v4 format provides 122 bits of randomness.
func generateSessionID() string {
	b := make([]byte, 16)
	rand.Read(b)
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // variant 10
	return hex.EncodeToString(b[:4]) + "-" +
		hex.EncodeToString(b[4:6]) + "-" +
		hex.EncodeToString(b[6:8]) + "-" +
		hex.EncodeToString(b[8:10]) + "-" +
		hex.EncodeToString(b[10:])
}
