//go:build !windows

package main

import (
	"context"
	"encoding/json"
	"log"
	"os"
	"os/exec"
	"strings"

	"github.com/saintzeroday/zds-core/remote"
	"github.com/creack/pty"
	"github.com/coder/websocket"
)

// openRemoteTerminal opens a live interactive shell on this host and bridges it
// to the operator's browser through the server relay. The agent dials OUT to the
// session's agent-WS (no inbound port); the server pipes its frames to the
// browser. Terminal output flows up; keystrokes and resize flow down.
func (a *Agent) openRemoteTerminal(sessionID string) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { <-a.stopCh; cancel() }()

	url := strings.TrimRight(a.cfg.ServerURL, "/") + "/api/v1/remote/agent-ws/" + sessionID
	httpClient := agentHTTPClient(a.cfg.Insecure, a.cfg.ServerPin, a.clientCert)
	conn, _, err := websocket.Dial(ctx, url, &websocket.DialOptions{
		HTTPClient: httpClient,
		HTTPHeader: a.authHeader(),
	})
	if err != nil {
		log.Printf("[terminal] dial session %s: %v", sessionID, err)
		return
	}
	defer conn.CloseNow()
	conn.SetReadLimit(16 << 20)

	shell := "/bin/bash"
	if _, err := os.Stat(shell); err != nil {
		shell = "/bin/sh"
	}
	cmd := exec.Command(shell)
	cmd.Env = append(os.Environ(), "TERM=xterm-256color")
	ptmx, err := pty.Start(cmd)
	if err != nil {
		log.Printf("[terminal] pty start: %v", err)
		return
	}
	defer func() { _ = ptmx.Close(); _ = cmd.Process.Kill() }()
	log.Printf("[terminal] session %s: %s started", sessionID, shell)

	// PTY output -> WebSocket (as TermData frames the browser renders).
	go func() {
		defer cancel()
		buf := make([]byte, 32*1024)
		for {
			n, rerr := ptmx.Read(buf)
			if n > 0 {
				frame, _ := remote.EncodeFrameBytes(remote.Frame{
					Type:    remote.FrameTypeTermData,
					Payload: append([]byte(nil), buf[:n]...),
				})
				if werr := conn.Write(ctx, websocket.MessageBinary, frame); werr != nil {
					return
				}
			}
			if rerr != nil {
				return
			}
		}
	}()

	// WebSocket -> PTY (keystrokes + resize from the operator).
	for {
		_, data, err := conn.Read(ctx)
		if err != nil {
			return
		}
		if len(data) < 5 {
			continue
		}
		switch data[0] {
		case remote.FrameTypeTermData:
			_, _ = ptmx.Write(data[5:])
		case remote.FrameTypeKeyEvent:
			var ke remote.KeyEvent
			if json.Unmarshal(data[5:], &ke) == nil && ke.Key != "" {
				_, _ = ptmx.Write([]byte(ke.Key))
			}
		case remote.FrameTypeResize:
			var rz remote.ResizeEvent
			if json.Unmarshal(data[5:], &rz) == nil && rz.Width > 0 && rz.Height > 0 {
				_ = pty.Setsize(ptmx, &pty.Winsize{Rows: uint16(rz.Height), Cols: uint16(rz.Width)})
			}
		}
	}
}
