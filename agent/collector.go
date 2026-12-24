package agent

import (
	"context"
	"sync"
	"time"
)

// Collector defines the interface for pluggable agent data collection modules.
type Collector interface {
	// Name returns a unique identifier for this collector.
	Name() string
	// Collect gathers data and returns events.
	Collect(ctx context.Context) ([]CollectedEvent, error)
	// Interval returns how often this collector should run.
	Interval() time.Duration
}

// CollectedEvent represents a single event produced by a collector.
type CollectedEvent struct {
	Timestamp time.Time
	Source    string            // collector name
	EventType string           // "file_change", "process", "connection", "event_log"
	Severity  string           // "info", "low", "medium", "high", "critical"
	Data      map[string]string
}

// collectorRegistry holds registered collectors.
var (
	registryMu   sync.RWMutex
	collectors   = make(map[string]Collector)
)

// RegisterCollector adds a collector to the global registry.
func RegisterCollector(c Collector) {
	registryMu.Lock()
	defer registryMu.Unlock()
	collectors[c.Name()] = c
}

// ListCollectors returns the names of all registered collectors.
func ListCollectors() []string {
	registryMu.RLock()
	defer registryMu.RUnlock()
	names := make([]string, 0, len(collectors))
	for name := range collectors {
		names = append(names, name)
	}
	return names
}

// GetCollector returns a collector by name, or nil if not found.
func GetCollector(name string) Collector {
	registryMu.RLock()
	defer registryMu.RUnlock()
	return collectors[name]
}

// ResetCollectors removes all registered collectors. Used in tests.
func ResetCollectors() {
	registryMu.Lock()
	defer registryMu.Unlock()
	collectors = make(map[string]Collector)
}

// RunCollectors starts all registered collectors, each on its own interval.
// It calls send with the collected events after each cycle. It blocks until
// ctx is cancelled.
func RunCollectors(ctx context.Context, send func([]CollectedEvent) error) error {
	registryMu.RLock()
	snapshot := make([]Collector, 0, len(collectors))
	for _, c := range collectors {
		snapshot = append(snapshot, c)
	}
	registryMu.RUnlock()

	if len(snapshot) == 0 {
		<-ctx.Done()
		return ctx.Err()
	}

	var wg sync.WaitGroup
	for _, c := range snapshot {
		wg.Add(1)
		go func(col Collector) {
			defer wg.Done()
			ticker := time.NewTicker(col.Interval())
			defer ticker.Stop()

			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					events, err := col.Collect(ctx)
					if err != nil {
						continue
					}
					if len(events) > 0 {
						_ = send(events)
					}
				}
			}
		}(c)
	}

	wg.Wait()
	return ctx.Err()
}
