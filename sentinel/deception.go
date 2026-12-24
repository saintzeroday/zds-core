package sentinel

import (
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"
)

// HoneyPortEvent records a zero-false-positive connection to an active Sentinel
// deception listener (catching automated Red AI network recon and lateral scans).
type HoneyPortEvent struct {
	ServiceName string `json:"service_name"`
	ListenAddr  string `json:"listen_addr"`
	RemoteAddr  string `json:"remote_addr"`
	ProbeSample string `json:"probe_sample,omitempty"`
	DetectedAt  string `json:"detected_at"`
}

// HoneyPortTrap binds a low-interaction fake internal service (e.g., Redis/SSH/admin
// banner) on an unused host port. Legitimate workloads never connect to it, so any
// inbound connection is an instant high-confidence T1046/T1021 deception tripwire.
type HoneyPortTrap struct {
	serviceName string
	banner      string
	ln          net.Listener
	onHit       func(HoneyPortEvent)

	mu     sync.Mutex
	events []HoneyPortEvent
	closed bool
}

// NewHoneyPortTrap starts a decoy TCP listener on listenAddr (e.g. "127.0.0.1:0").
func NewHoneyPortTrap(serviceName, listenAddr, banner string, onHit func(HoneyPortEvent)) (*HoneyPortTrap, error) {
	if strings.TrimSpace(serviceName) == "" {
		serviceName = "internal-redis"
	}
	if banner == "" {
		banner = "-NOAUTH Authentication required.\r\n"
	}
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("listen honeyport %s: %w", listenAddr, err)
	}
	return &HoneyPortTrap{
		serviceName: serviceName,
		banner:      banner,
		ln:          ln,
		onHit:       onHit,
	}, nil
}

// Addr returns the bound TCP address of the honey-port trap.
func (h *HoneyPortTrap) Addr() string {
	return h.ln.Addr().String()
}

// Start accepts inbound recon connections until ctx is cancelled or Close is called.
func (h *HoneyPortTrap) Start(ctx context.Context) {
	go func() {
		<-ctx.Done()
		_ = h.Close()
	}()
	go h.acceptLoop()
}

// Close shuts down the decoy listener cleanly.
func (h *HoneyPortTrap) Close() error {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return nil
	}
	h.closed = true
	h.mu.Unlock()
	return h.ln.Close()
}

// DrainSignals returns and clears all accumulated deception_honeyport:* signals.
func (h *HoneyPortTrap) DrainSignals() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.events) == 0 {
		return nil
	}
	out := make([]string, 0, len(h.events))
	for _, ev := range h.events {
		host, _, err := net.SplitHostPort(ev.RemoteAddr)
		if err != nil {
			host = ev.RemoteAddr
		}
		out = append(out, fmt.Sprintf("deception_honeyport:connect:%s:%s", h.serviceName, host))
	}
	h.events = nil
	return out
}

func (h *HoneyPortTrap) acceptLoop() {
	for {
		conn, err := h.ln.Accept()
		if err != nil {
			h.mu.Lock()
			done := h.closed
			h.mu.Unlock()
			if done {
				return
			}
			continue
		}
		go h.handleConn(conn)
	}
}

func (h *HoneyPortTrap) handleConn(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(1500 * time.Millisecond))
	_, _ = io.WriteString(conn, h.banner)
	buf := make([]byte, 256)
	n, _ := conn.Read(buf)
	sample := strings.TrimSpace(RedactSecrets(string(buf[:n])))

	ev := HoneyPortEvent{
		ServiceName: h.serviceName,
		ListenAddr:  h.ln.Addr().String(),
		RemoteAddr:  conn.RemoteAddr().String(),
		ProbeSample: sample,
		DetectedAt:  time.Now().UTC().Format(time.RFC3339),
	}
	h.mu.Lock()
	h.events = append(h.events, ev)
	cb := h.onHit
	h.mu.Unlock()
	if cb != nil {
		cb(ev)
	}
}
