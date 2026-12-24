package remote

import (
	"encoding/json"
	"fmt"
)

// TerminalResize sends a resize event to the agent via the session's
// browserFrames channel so the agent can resize its PTY.
func TerminalResize(session *Session, width, height int) error {
	if !IsTerminalSession(session) {
		return fmt.Errorf("session %q is not a terminal session", session.ID)
	}
	evt := ResizeEvent{Width: width, Height: height}
	data, err := json.Marshal(evt)
	if err != nil {
		return fmt.Errorf("marshaling resize event: %w", err)
	}
	frame := Frame{Type: FrameTypeResize, Payload: data}
	select {
	case session.browserFrames <- frame:
		return nil
	case <-session.done:
		return fmt.Errorf("session %q is closed", session.ID)
	}
}

// IsTerminalSession checks if a session is a terminal session.
func IsTerminalSession(session *Session) bool {
	return session.Type == SessionTypeTerminal
}
