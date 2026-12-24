// Package remote implements the WebSocket-based remote desktop/terminal protocol.
//
// Architecture:
//   - Binary frame protocol: [1 byte type][4 bytes length BE][payload]
//   - Browser connects to /api/v1/remote/sessions/{id}/ws
//   - Agent connects to /api/v1/remote/agent-ws/{id}
//   - SessionManager relays frames between browser and agent via buffered channels
//
// The protocol supports desktop (JPEG tile), terminal (raw bytes), and file
// transfer (chunked) session types. Frame types include screen data, keyboard
// events, mouse events, clipboard sync, terminal resize, control messages,
// terminal data, file chunks, audio, and ping/pong.
//
// Security:
//   - WebSocket origin checking is enabled by default (no InsecureSkipVerify)
//   - Agent connections are authenticated via API key before WebSocket upgrade
//   - Maximum payload size is 16 MB to prevent memory exhaustion
//   - Session IDs are generated with crypto/rand (UUID v4)
//
// NOTE: Remote desktop is designed but not yet deployed in production.
// The agent-side implementation is planned but not yet built.
package remote

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// Frame types for the binary protocol.
// Values are single bytes sent on the wire as the first byte of each frame.
const (
	FrameTypeScreenData byte = 0x01
	FrameTypeKeyEvent   byte = 0x02
	FrameTypeMouseEvent byte = 0x03
	FrameTypeClipboard  byte = 0x04
	FrameTypeResize     byte = 0x05
	FrameTypeControl    byte = 0x06
	FrameTypeTermData   byte = 0x07
	FrameTypeFileChunk  byte = 0x08
	FrameTypeAudio      byte = 0x09
	FrameTypePing       byte = 0x0A
	FrameTypePong       byte = 0x0B
)

// MaxPayloadSize is the maximum frame payload size (16MB).
const MaxPayloadSize = 16 * 1024 * 1024

// headerSize is the wire header: 1 byte type + 4 bytes length.
const headerSize = 5

// Session types.
const (
	SessionTypeDesktop  = "desktop"
	SessionTypeTerminal = "terminal"
	SessionTypeFile     = "file_transfer"
)

// Frame is the wire format unit for the remote desktop protocol.
// Wire format: [1 byte type][4 bytes length big-endian][payload]
type Frame struct {
	Type    byte
	Payload []byte
}

// EncodeFrame serializes a frame to wire format and writes it to w.
func EncodeFrame(w io.Writer, f Frame) error {
	if len(f.Payload) > MaxPayloadSize {
		return fmt.Errorf("payload size %d exceeds maximum %d", len(f.Payload), MaxPayloadSize)
	}
	header := make([]byte, headerSize)
	header[0] = f.Type
	binary.BigEndian.PutUint32(header[1:5], uint32(len(f.Payload)))
	if _, err := w.Write(header); err != nil {
		return fmt.Errorf("writing frame header: %w", err)
	}
	if len(f.Payload) > 0 {
		if _, err := w.Write(f.Payload); err != nil {
			return fmt.Errorf("writing frame payload: %w", err)
		}
	}
	return nil
}

// DecodeFrame reads a single frame from r.
func DecodeFrame(r io.Reader) (Frame, error) {
	header := make([]byte, headerSize)
	if _, err := io.ReadFull(r, header); err != nil {
		return Frame{}, fmt.Errorf("reading frame header: %w", err)
	}
	frameType := header[0]
	length := binary.BigEndian.Uint32(header[1:5])
	if length > MaxPayloadSize {
		return Frame{}, fmt.Errorf("payload size %d exceeds maximum %d", length, MaxPayloadSize)
	}
	var payload []byte
	if length > 0 {
		payload = make([]byte, length)
		if _, err := io.ReadFull(r, payload); err != nil {
			return Frame{}, fmt.Errorf("reading frame payload: %w", err)
		}
	}
	return Frame{Type: frameType, Payload: payload}, nil
}

// EncodeFrameBytes returns the wire-format bytes for a frame.
func EncodeFrameBytes(f Frame) ([]byte, error) {
	if len(f.Payload) > MaxPayloadSize {
		return nil, fmt.Errorf("payload size %d exceeds maximum %d", len(f.Payload), MaxPayloadSize)
	}
	buf := make([]byte, headerSize+len(f.Payload))
	buf[0] = f.Type
	binary.BigEndian.PutUint32(buf[1:5], uint32(len(f.Payload)))
	copy(buf[headerSize:], f.Payload)
	return buf, nil
}

// SessionRequest is sent by the browser to initiate a remote session.
type SessionRequest struct {
	AgentID     string `json:"agent_id"`
	SessionType string `json:"session_type"`
	Width       int    `json:"width"`
	Height      int    `json:"height"`
	Quality     int    `json:"quality"`
}

// Validate checks that the session request has required fields.
func (r SessionRequest) Validate() error {
	if r.AgentID == "" {
		return errors.New("agent_id is required")
	}
	switch r.SessionType {
	case SessionTypeDesktop, SessionTypeTerminal, SessionTypeFile:
		// ok
	default:
		return fmt.Errorf("invalid session type %q", r.SessionType)
	}
	if r.Width <= 0 || r.Height <= 0 {
		return errors.New("width and height must be positive")
	}
	if r.SessionType == SessionTypeDesktop && (r.Quality < 1 || r.Quality > 100) {
		return errors.New("quality must be between 1 and 100")
	}
	return nil
}

// SessionResponse is returned by the server after a session request.
type SessionResponse struct {
	SessionID string `json:"session_id"`
	Accepted  bool   `json:"accepted"`
	Error     string `json:"error,omitempty"`
	WSPath    string `json:"ws_path"`
}

// KeyEvent is the payload for FrameTypeKeyEvent.
type KeyEvent struct {
	Key   string `json:"key"`
	Down  bool   `json:"down"`
	Shift bool   `json:"shift"`
	Ctrl  bool   `json:"ctrl"`
	Alt   bool   `json:"alt"`
	Meta  bool   `json:"meta"`
}

// MouseEvent is the payload for FrameTypeMouseEvent.
type MouseEvent struct {
	X      int    `json:"x"`
	Y      int    `json:"y"`
	Button int    `json:"button"`
	Action string `json:"action"`
	DeltaX int    `json:"delta_x"`
	DeltaY int    `json:"delta_y"`
}

// ResizeEvent is the payload for FrameTypeResize.
type ResizeEvent struct {
	Width  int `json:"width"`
	Height int `json:"height"`
}

// ControlEvent is the payload for FrameTypeControl.
type ControlEvent struct {
	Action  string `json:"action"`
	Quality int    `json:"quality,omitempty"`
}

// FileChunk is the payload for FrameTypeFileChunk.
type FileChunk struct {
	TransferID string `json:"transfer_id"`
	FileName   string `json:"file_name"`
	ChunkIndex int    `json:"chunk_index"`
	TotalSize  int64  `json:"total_size"`
	Data       []byte `json:"data"`
	Done       bool   `json:"done"`
}

// MarshalKeyEvent encodes a KeyEvent as a Frame.
func MarshalKeyEvent(e KeyEvent) (Frame, error) {
	data, err := json.Marshal(e)
	if err != nil {
		return Frame{}, fmt.Errorf("marshaling key event: %w", err)
	}
	return Frame{Type: FrameTypeKeyEvent, Payload: data}, nil
}

// UnmarshalKeyEvent decodes a KeyEvent from a Frame payload.
func UnmarshalKeyEvent(payload []byte) (KeyEvent, error) {
	var e KeyEvent
	if err := json.Unmarshal(payload, &e); err != nil {
		return KeyEvent{}, fmt.Errorf("unmarshaling key event: %w", err)
	}
	return e, nil
}

// MarshalMouseEvent encodes a MouseEvent as a Frame.
func MarshalMouseEvent(e MouseEvent) (Frame, error) {
	data, err := json.Marshal(e)
	if err != nil {
		return Frame{}, fmt.Errorf("marshaling mouse event: %w", err)
	}
	return Frame{Type: FrameTypeMouseEvent, Payload: data}, nil
}

// UnmarshalMouseEvent decodes a MouseEvent from a Frame payload.
func UnmarshalMouseEvent(payload []byte) (MouseEvent, error) {
	var e MouseEvent
	if err := json.Unmarshal(payload, &e); err != nil {
		return MouseEvent{}, fmt.Errorf("unmarshaling mouse event: %w", err)
	}
	return e, nil
}

// MarshalResizeEvent encodes a ResizeEvent as a Frame.
func MarshalResizeEvent(e ResizeEvent) (Frame, error) {
	data, err := json.Marshal(e)
	if err != nil {
		return Frame{}, fmt.Errorf("marshaling resize event: %w", err)
	}
	return Frame{Type: FrameTypeResize, Payload: data}, nil
}

// UnmarshalResizeEvent decodes a ResizeEvent from a Frame payload.
func UnmarshalResizeEvent(payload []byte) (ResizeEvent, error) {
	var e ResizeEvent
	if err := json.Unmarshal(payload, &e); err != nil {
		return ResizeEvent{}, fmt.Errorf("unmarshaling resize event: %w", err)
	}
	return e, nil
}

// MarshalControlEvent encodes a ControlEvent as a Frame.
func MarshalControlEvent(e ControlEvent) (Frame, error) {
	data, err := json.Marshal(e)
	if err != nil {
		return Frame{}, fmt.Errorf("marshaling control event: %w", err)
	}
	return Frame{Type: FrameTypeControl, Payload: data}, nil
}

// UnmarshalControlEvent decodes a ControlEvent from a Frame payload.
func UnmarshalControlEvent(payload []byte) (ControlEvent, error) {
	var e ControlEvent
	if err := json.Unmarshal(payload, &e); err != nil {
		return ControlEvent{}, fmt.Errorf("unmarshaling control event: %w", err)
	}
	return e, nil
}

// MarshalFileChunk encodes a FileChunk as a Frame.
func MarshalFileChunk(c FileChunk) (Frame, error) {
	data, err := json.Marshal(c)
	if err != nil {
		return Frame{}, fmt.Errorf("marshaling file chunk: %w", err)
	}
	return Frame{Type: FrameTypeFileChunk, Payload: data}, nil
}

// UnmarshalFileChunk decodes a FileChunk from a Frame payload.
func UnmarshalFileChunk(payload []byte) (FileChunk, error) {
	var c FileChunk
	if err := json.Unmarshal(payload, &c); err != nil {
		return FileChunk{}, fmt.Errorf("unmarshaling file chunk: %w", err)
	}
	return c, nil
}
