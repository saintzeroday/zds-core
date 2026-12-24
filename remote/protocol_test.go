package remote

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestEncodeDecodeFrame(t *testing.T) {
	tests := []struct {
		name    string
		frame   Frame
		wantErr bool
	}{
		{
			name:  "screen data",
			frame: Frame{Type: FrameTypeScreenData, Payload: []byte{0xFF, 0xD8, 0xFF, 0xE0}},
		},
		{
			name:  "key event",
			frame: Frame{Type: FrameTypeKeyEvent, Payload: []byte(`{"key":"a","down":true}`)},
		},
		{
			name:  "mouse event",
			frame: Frame{Type: FrameTypeMouseEvent, Payload: []byte(`{"x":100,"y":200}`)},
		},
		{
			name:  "clipboard",
			frame: Frame{Type: FrameTypeClipboard, Payload: []byte("hello clipboard")},
		},
		{
			name:  "resize",
			frame: Frame{Type: FrameTypeResize, Payload: []byte(`{"width":1920,"height":1080}`)},
		},
		{
			name:  "control",
			frame: Frame{Type: FrameTypeControl, Payload: []byte(`{"action":"pause"}`)},
		},
		{
			name:  "terminal data",
			frame: Frame{Type: FrameTypeTermData, Payload: []byte("ls -la\r\n")},
		},
		{
			name:  "file chunk",
			frame: Frame{Type: FrameTypeFileChunk, Payload: []byte(`{"transfer_id":"abc"}`)},
		},
		{
			name:  "audio",
			frame: Frame{Type: FrameTypeAudio, Payload: []byte{0x00, 0x01, 0x02}},
		},
		{
			name:  "ping",
			frame: Frame{Type: FrameTypePing, Payload: []byte("ping")},
		},
		{
			name:  "pong",
			frame: Frame{Type: FrameTypePong, Payload: []byte("pong")},
		},
		{
			name:  "empty payload",
			frame: Frame{Type: FrameTypePing, Payload: nil},
		},
		{
			name:  "zero length payload",
			frame: Frame{Type: FrameTypeTermData, Payload: []byte{}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			err := EncodeFrame(&buf, tt.frame)
			if err != nil {
				t.Fatalf("EncodeFrame(%v) error = %v", tt.name, err)
			}

			got, err := DecodeFrame(&buf)
			if err != nil {
				t.Fatalf("DecodeFrame(%v) error = %v", tt.name, err)
			}

			if got.Type != tt.frame.Type {
				t.Errorf("DecodeFrame(%v).Type = %v, want %v", tt.name, got.Type, tt.frame.Type)
			}
			if !bytes.Equal(got.Payload, tt.frame.Payload) {
				// nil and empty slice are equivalent for our purposes
				if len(got.Payload) != 0 || len(tt.frame.Payload) != 0 {
					t.Errorf("DecodeFrame(%v).Payload = %v, want %v", tt.name, got.Payload, tt.frame.Payload)
				}
			}
		})
	}
}

func TestEncodeFrameMaxPayload(t *testing.T) {
	oversized := make([]byte, MaxPayloadSize+1)
	var buf bytes.Buffer
	err := EncodeFrame(&buf, Frame{Type: FrameTypeScreenData, Payload: oversized})
	if err == nil {
		t.Error("EncodeFrame() with oversized payload: got nil error, want error")
	}
	if !strings.Contains(err.Error(), "exceeds maximum") {
		t.Errorf("EncodeFrame() error = %v, want error containing 'exceeds maximum'", err)
	}
}

func TestDecodeFrameMaxPayload(t *testing.T) {
	// Craft a header claiming a payload larger than MaxPayloadSize.
	var buf bytes.Buffer
	header := []byte{FrameTypeScreenData, 0x01, 0x00, 0x00, 0x01} // 16MB + 1
	buf.Write(header)

	_, err := DecodeFrame(&buf)
	if err == nil {
		t.Error("DecodeFrame() with oversized length: got nil error, want error")
	}
	if !strings.Contains(err.Error(), "exceeds maximum") {
		t.Errorf("DecodeFrame() error = %v, want error containing 'exceeds maximum'", err)
	}
}

func TestEncodeFrameBytes(t *testing.T) {
	f := Frame{Type: FrameTypeTermData, Payload: []byte("hello")}
	data, err := EncodeFrameBytes(f)
	if err != nil {
		t.Fatalf("EncodeFrameBytes() error = %v", err)
	}

	got, err := DecodeFrame(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("DecodeFrame() error = %v", err)
	}
	if got.Type != f.Type {
		t.Errorf("round-trip Type = %v, want %v", got.Type, f.Type)
	}
	if !bytes.Equal(got.Payload, f.Payload) {
		t.Errorf("round-trip Payload = %v, want %v", got.Payload, f.Payload)
	}
}

func TestEncodeFrameBytesMaxPayload(t *testing.T) {
	oversized := make([]byte, MaxPayloadSize+1)
	_, err := EncodeFrameBytes(Frame{Type: FrameTypeScreenData, Payload: oversized})
	if err == nil {
		t.Error("EncodeFrameBytes() with oversized payload: got nil error, want error")
	}
}

func TestKeyEventMarshalRoundTrip(t *testing.T) {
	original := KeyEvent{Key: "Enter", Down: true, Shift: false, Ctrl: true, Alt: false, Meta: false}
	f, err := MarshalKeyEvent(original)
	if err != nil {
		t.Fatalf("MarshalKeyEvent() error = %v", err)
	}
	if f.Type != FrameTypeKeyEvent {
		t.Errorf("MarshalKeyEvent().Type = %v, want %v", f.Type, FrameTypeKeyEvent)
	}

	got, err := UnmarshalKeyEvent(f.Payload)
	if err != nil {
		t.Fatalf("UnmarshalKeyEvent() error = %v", err)
	}
	if got != original {
		t.Errorf("UnmarshalKeyEvent() = %v, want %v", got, original)
	}
}

func TestMouseEventMarshalRoundTrip(t *testing.T) {
	original := MouseEvent{X: 500, Y: 300, Button: 0, Action: "down", DeltaX: 0, DeltaY: 0}
	f, err := MarshalMouseEvent(original)
	if err != nil {
		t.Fatalf("MarshalMouseEvent() error = %v", err)
	}
	if f.Type != FrameTypeMouseEvent {
		t.Errorf("MarshalMouseEvent().Type = %v, want %v", f.Type, FrameTypeMouseEvent)
	}

	got, err := UnmarshalMouseEvent(f.Payload)
	if err != nil {
		t.Fatalf("UnmarshalMouseEvent() error = %v", err)
	}
	if got != original {
		t.Errorf("UnmarshalMouseEvent() = %v, want %v", got, original)
	}
}

func TestResizeEventMarshalRoundTrip(t *testing.T) {
	original := ResizeEvent{Width: 1920, Height: 1080}
	f, err := MarshalResizeEvent(original)
	if err != nil {
		t.Fatalf("MarshalResizeEvent() error = %v", err)
	}
	if f.Type != FrameTypeResize {
		t.Errorf("MarshalResizeEvent().Type = %v, want %v", f.Type, FrameTypeResize)
	}

	got, err := UnmarshalResizeEvent(f.Payload)
	if err != nil {
		t.Fatalf("UnmarshalResizeEvent() error = %v", err)
	}
	if got != original {
		t.Errorf("UnmarshalResizeEvent() = %v, want %v", got, original)
	}
}

func TestControlEventMarshalRoundTrip(t *testing.T) {
	original := ControlEvent{Action: "quality", Quality: 75}
	f, err := MarshalControlEvent(original)
	if err != nil {
		t.Fatalf("MarshalControlEvent() error = %v", err)
	}
	if f.Type != FrameTypeControl {
		t.Errorf("MarshalControlEvent().Type = %v, want %v", f.Type, FrameTypeControl)
	}

	got, err := UnmarshalControlEvent(f.Payload)
	if err != nil {
		t.Fatalf("UnmarshalControlEvent() error = %v", err)
	}
	if got != original {
		t.Errorf("UnmarshalControlEvent() = %v, want %v", got, original)
	}
}

func TestFileChunkMarshalRoundTrip(t *testing.T) {
	original := FileChunk{
		TransferID: "xfer-001",
		FileName:   "report.pdf",
		ChunkIndex: 3,
		TotalSize:  1048576,
		Data:       []byte("chunk data here"),
		Done:       false,
	}
	f, err := MarshalFileChunk(original)
	if err != nil {
		t.Fatalf("MarshalFileChunk() error = %v", err)
	}
	if f.Type != FrameTypeFileChunk {
		t.Errorf("MarshalFileChunk().Type = %v, want %v", f.Type, FrameTypeFileChunk)
	}

	got, err := UnmarshalFileChunk(f.Payload)
	if err != nil {
		t.Fatalf("UnmarshalFileChunk() error = %v", err)
	}
	if got.TransferID != original.TransferID {
		t.Errorf("FileChunk.TransferID = %v, want %v", got.TransferID, original.TransferID)
	}
	if got.FileName != original.FileName {
		t.Errorf("FileChunk.FileName = %v, want %v", got.FileName, original.FileName)
	}
	if got.ChunkIndex != original.ChunkIndex {
		t.Errorf("FileChunk.ChunkIndex = %v, want %v", got.ChunkIndex, original.ChunkIndex)
	}
	if got.TotalSize != original.TotalSize {
		t.Errorf("FileChunk.TotalSize = %v, want %v", got.TotalSize, original.TotalSize)
	}
	if !bytes.Equal(got.Data, original.Data) {
		t.Errorf("FileChunk.Data = %v, want %v", got.Data, original.Data)
	}
	if got.Done != original.Done {
		t.Errorf("FileChunk.Done = %v, want %v", got.Done, original.Done)
	}
}

func TestKeyEventJSON(t *testing.T) {
	e := KeyEvent{Key: "a", Down: true, Ctrl: true}
	data, err := json.Marshal(e)
	if err != nil {
		t.Fatalf("json.Marshal(KeyEvent) error = %v", err)
	}
	var got KeyEvent
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatalf("json.Unmarshal(KeyEvent) error = %v", err)
	}
	if got != e {
		t.Errorf("json round-trip KeyEvent = %v, want %v", got, e)
	}
}

func TestMouseEventJSON(t *testing.T) {
	e := MouseEvent{X: 10, Y: 20, Button: 2, Action: "up", DeltaX: -1, DeltaY: 3}
	data, err := json.Marshal(e)
	if err != nil {
		t.Fatalf("json.Marshal(MouseEvent) error = %v", err)
	}
	var got MouseEvent
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatalf("json.Unmarshal(MouseEvent) error = %v", err)
	}
	if got != e {
		t.Errorf("json round-trip MouseEvent = %v, want %v", got, e)
	}
}

func TestResizeEventJSON(t *testing.T) {
	e := ResizeEvent{Width: 800, Height: 600}
	data, err := json.Marshal(e)
	if err != nil {
		t.Fatalf("json.Marshal(ResizeEvent) error = %v", err)
	}
	var got ResizeEvent
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatalf("json.Unmarshal(ResizeEvent) error = %v", err)
	}
	if got != e {
		t.Errorf("json round-trip ResizeEvent = %v, want %v", got, e)
	}
}

func TestControlEventJSON(t *testing.T) {
	e := ControlEvent{Action: "disconnect"}
	data, err := json.Marshal(e)
	if err != nil {
		t.Fatalf("json.Marshal(ControlEvent) error = %v", err)
	}
	var got ControlEvent
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatalf("json.Unmarshal(ControlEvent) error = %v", err)
	}
	if got != e {
		t.Errorf("json round-trip ControlEvent = %v, want %v", got, e)
	}
}

func TestSessionRequestValidate(t *testing.T) {
	tests := []struct {
		name    string
		req     SessionRequest
		wantErr bool
	}{
		{
			name:    "valid desktop",
			req:     SessionRequest{AgentID: "abc-123", SessionType: SessionTypeDesktop, Width: 1920, Height: 1080, Quality: 80},
			wantErr: false,
		},
		{
			name:    "valid terminal",
			req:     SessionRequest{AgentID: "abc-123", SessionType: SessionTypeTerminal, Width: 80, Height: 24, Quality: 0},
			wantErr: false,
		},
		{
			name:    "missing agent id",
			req:     SessionRequest{SessionType: SessionTypeDesktop, Width: 1920, Height: 1080, Quality: 80},
			wantErr: true,
		},
		{
			name:    "invalid session type",
			req:     SessionRequest{AgentID: "abc", SessionType: "vnc", Width: 1920, Height: 1080},
			wantErr: true,
		},
		{
			name:    "zero width",
			req:     SessionRequest{AgentID: "abc", SessionType: SessionTypeTerminal, Width: 0, Height: 24},
			wantErr: true,
		},
		{
			name:    "desktop quality too high",
			req:     SessionRequest{AgentID: "abc", SessionType: SessionTypeDesktop, Width: 1920, Height: 1080, Quality: 101},
			wantErr: true,
		},
		{
			name:    "desktop quality zero",
			req:     SessionRequest{AgentID: "abc", SessionType: SessionTypeDesktop, Width: 1920, Height: 1080, Quality: 0},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.req.Validate()
			if (err != nil) != tt.wantErr {
				t.Errorf("Validate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestMultipleFramesSequential(t *testing.T) {
	var buf bytes.Buffer
	frames := []Frame{
		{Type: FrameTypePing, Payload: []byte("1")},
		{Type: FrameTypeTermData, Payload: []byte("ls\r\n")},
		{Type: FrameTypePong, Payload: []byte("2")},
	}

	for _, f := range frames {
		if err := EncodeFrame(&buf, f); err != nil {
			t.Fatalf("EncodeFrame() error = %v", err)
		}
	}

	for i, want := range frames {
		got, err := DecodeFrame(&buf)
		if err != nil {
			t.Fatalf("DecodeFrame() frame %d error = %v", i, err)
		}
		if got.Type != want.Type {
			t.Errorf("frame %d Type = %v, want %v", i, got.Type, want.Type)
		}
		if !bytes.Equal(got.Payload, want.Payload) {
			t.Errorf("frame %d Payload = %v, want %v", i, got.Payload, want.Payload)
		}
	}
}
