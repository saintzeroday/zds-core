// Package eventbus is the in-process publish/subscribe backbone that decouples
// producers of domain events (scans completing, findings created, EDR alerts,
// auth activity) from the subsystems that react to them (incident workflows,
// enrichment chains, notifications).
//
// Usage: New a Bus, Subscribe handlers by topic (or "*" for all), Start the
// worker goroutines, then Publish events. Publish never blocks the caller —
// events are buffered and dropped if the buffer is full, so this bus favors
// liveness over delivery guarantees. Well-known topic names live in topics.go;
// NewEvent in helpers.go marshals payloads.
//
// Entry points: New, (*Bus).Subscribe, (*Bus).Publish, (*Bus).Start/Stop.
//
// Callers: wired up at server startup (see cmd/ and the API/incident packages).
//
// Where to look if it breaks: dropped events mean a full buffer (raise
// WithBufferSize or WithWorkers); a handler hang is bounded by the 5s per-handler
// timeout in dispatch; a panic on Publish after Stop is intentionally recovered
// (the close-then-drop race is documented inline in Publish).
package eventbus

import (
	"context"
	"encoding/json"
	"log"
	"sync"
	"time"
)

// Event represents a domain event.
type Event struct {
	Topic     string          `json:"topic"`
	TenantID  int64           `json:"tenant_id"`
	Timestamp time.Time       `json:"timestamp"`
	Source    string          `json:"source"`
	Payload   json.RawMessage `json:"payload"`
}

// Handler processes an event.
type Handler func(context.Context, Event) error

// Bus is an in-process pub/sub event bus.
type Bus struct {
	mu       sync.RWMutex
	handlers map[string][]Handler
	ch       chan Event
	ctx      context.Context
	cancel   context.CancelFunc
	wg       sync.WaitGroup
	workers  int
}

// Option configures a Bus.
type Option func(*Bus)

// WithBufferSize sets the event channel buffer size.
func WithBufferSize(n int) Option {
	return func(b *Bus) {
		if n > 0 {
			b.ch = make(chan Event, n)
		}
	}
}

// WithWorkers sets the number of worker goroutines.
func WithWorkers(n int) Option {
	return func(b *Bus) {
		if n > 0 {
			b.workers = n
		}
	}
}

// New creates a new Bus with the given options.
// Defaults: buffer 1024, workers 4.
func New(opts ...Option) *Bus {
	ctx, cancel := context.WithCancel(context.Background())
	b := &Bus{
		handlers: make(map[string][]Handler),
		ch:       make(chan Event, 1024),
		ctx:      ctx,
		cancel:   cancel,
		workers:  4,
	}
	for _, opt := range opts {
		opt(b)
	}
	return b
}

// Subscribe registers a handler for the given topic.
// Use "*" to subscribe to all topics.
func (b *Bus) Subscribe(topic string, handler Handler) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.handlers[topic] = append(b.handlers[topic], handler)
}

// Publish sends an event to the bus. It never blocks the caller.
// If the channel is full the event is dropped and a warning is logged.
func (b *Bus) Publish(ctx context.Context, event Event) {
	// A Publish racing with Stop() (which closes b.ch) would panic on send to a
	// closed channel. Recover and drop — consistent with the drop-if-full
	// semantics: once the bus is stopped, events are simply dropped.
	defer func() { _ = recover() }()
	select {
	case b.ch <- event:
	default:
		log.Printf("eventbus: channel full, dropping event topic=%s", event.Topic)
	}
}

// Start launches worker goroutines that process events.
func (b *Bus) Start() {
	for i := 0; i < b.workers; i++ {
		b.wg.Add(1)
		go b.worker()
	}
}

// Stop cancels the context, closes the channel so workers drain and exit,
// then waits for all workers to finish.
func (b *Bus) Stop() {
	b.cancel()
	close(b.ch)
	b.wg.Wait()
}

func (b *Bus) worker() {
	defer b.wg.Done()
	for event := range b.ch {
		b.dispatch(event)
	}
}

func (b *Bus) dispatch(event Event) {
	b.mu.RLock()
	exact := b.handlers[event.Topic]
	wildcard := b.handlers["*"]
	// Copy slices under lock so we can release it before calling handlers.
	handlers := make([]Handler, 0, len(exact)+len(wildcard))
	handlers = append(handlers, exact...)
	handlers = append(handlers, wildcard...)
	b.mu.RUnlock()

	for _, h := range handlers {
		ctx, cancel := context.WithTimeout(b.ctx, 5*time.Second)
		if err := h(ctx, event); err != nil {
			log.Printf("eventbus: handler error topic=%s: %v", event.Topic, err)
		}
		cancel()
	}
}
