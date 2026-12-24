package agent

import (
	"context"
	"time"
)

// NetConnection holds information about an active network connection.
type NetConnection struct {
	Protocol   string // "tcp", "udp"
	LocalAddr  string
	RemoteAddr string
	State      string // "ESTABLISHED", "LISTEN", etc.
	PID        string
}

// NetConnReader abstracts reading network connections so tests can inject mock data.
type NetConnReader interface {
	ReadConnections() ([]NetConnection, error)
}

// NetConnCollector collects active TCP/UDP network connections.
type NetConnCollector struct {
	interval time.Duration
	reader   NetConnReader
}

// NewNetConnCollector creates a network connection collector with the platform default reader.
func NewNetConnCollector(interval time.Duration) *NetConnCollector {
	return &NetConnCollector{
		interval: interval,
		reader:   defaultNetConnReader(),
	}
}

// NewNetConnCollectorWithReader creates a network connection collector with a custom reader (for testing).
func NewNetConnCollectorWithReader(interval time.Duration, reader NetConnReader) *NetConnCollector {
	return &NetConnCollector{
		interval: interval,
		reader:   reader,
	}
}

// Name returns "netconn".
func (n *NetConnCollector) Name() string { return "netconn" }

// Interval returns the configured collection interval.
func (n *NetConnCollector) Interval() time.Duration { return n.interval }

// Collect gathers active network connections and returns events.
func (n *NetConnCollector) Collect(ctx context.Context) ([]CollectedEvent, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	conns, err := n.reader.ReadConnections()
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	events := make([]CollectedEvent, 0, len(conns))
	for _, conn := range conns {
		events = append(events, CollectedEvent{
			Timestamp: now,
			Source:    "netconn",
			EventType: "connection",
			Severity:  "info",
			Data: map[string]string{
				"protocol":    conn.Protocol,
				"local_addr":  conn.LocalAddr,
				"remote_addr": conn.RemoteAddr,
				"state":       conn.State,
				"pid":         conn.PID,
			},
		})
	}

	return events, nil
}
