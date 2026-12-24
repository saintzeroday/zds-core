package agent

import (
	"context"
	"time"
)

// ProcessInfo holds information about a running process.
type ProcessInfo struct {
	PID     string
	Name    string
	User    string
	CmdLine string
	CPU     string // percentage as string
	Memory  string // percentage as string
}

// ProcessReader abstracts reading the process list so tests can inject mock data.
type ProcessReader interface {
	ReadProcesses() ([]ProcessInfo, error)
}

// ProcessCollector collects running process information.
type ProcessCollector struct {
	interval time.Duration
	reader   ProcessReader
}

// NewProcessCollector creates a process list collector with the platform default reader.
func NewProcessCollector(interval time.Duration) *ProcessCollector {
	return &ProcessCollector{
		interval: interval,
		reader:   defaultProcessReader(),
	}
}

// NewProcessCollectorWithReader creates a process collector with a custom reader (for testing).
func NewProcessCollectorWithReader(interval time.Duration, reader ProcessReader) *ProcessCollector {
	return &ProcessCollector{
		interval: interval,
		reader:   reader,
	}
}

// Name returns "process".
func (p *ProcessCollector) Name() string { return "process" }

// Interval returns the configured collection interval.
func (p *ProcessCollector) Interval() time.Duration { return p.interval }

// Collect gathers the current process list and returns events.
func (p *ProcessCollector) Collect(ctx context.Context) ([]CollectedEvent, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	procs, err := p.reader.ReadProcesses()
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	events := make([]CollectedEvent, 0, len(procs))
	for _, proc := range procs {
		events = append(events, CollectedEvent{
			Timestamp: now,
			Source:    "process",
			EventType: "process",
			Severity:  "info",
			Data: map[string]string{
				"pid":     proc.PID,
				"name":    proc.Name,
				"user":    proc.User,
				"cmdline": proc.CmdLine,
				"cpu":     proc.CPU,
				"memory":  proc.Memory,
			},
		})
	}

	return events, nil
}
