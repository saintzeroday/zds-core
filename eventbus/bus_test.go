package eventbus

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestPublishSubscribe(t *testing.T) {
	t.Run("handler receives published event", func(t *testing.T) {
		t.Helper()
		bus := New(WithBufferSize(16), WithWorkers(1))
		got := make(chan Event, 1)
		bus.Subscribe(TopicFindingCreated, func(_ context.Context, e Event) error {
			got <- e
			return nil
		})
		bus.Start()
		defer bus.Stop()

		evt := MustNewEvent(TopicFindingCreated, 1, "scanner", map[string]string{"id": "f1"})
		bus.Publish(context.Background(), evt)

		select {
		case received := <-got:
			if received.Topic != TopicFindingCreated {
				t.Errorf("Topic = %q, want %q", received.Topic, TopicFindingCreated)
			}
			if received.TenantID != 1 {
				t.Errorf("TenantID = %d, want 1", received.TenantID)
			}
		case <-time.After(2 * time.Second):
			t.Error("timed out waiting for event")
		}
	})
}

func TestWildcardSubscriber(t *testing.T) {
	t.Run("wildcard receives all topics", func(t *testing.T) {
		t.Helper()
		bus := New(WithBufferSize(16), WithWorkers(1))
		var count atomic.Int64
		done := make(chan struct{})
		bus.Subscribe("*", func(_ context.Context, e Event) error {
			if count.Add(1) == 3 {
				close(done)
			}
			return nil
		})
		bus.Start()
		defer bus.Stop()

		bus.Publish(context.Background(), MustNewEvent(TopicFindingCreated, 1, "a", nil))
		bus.Publish(context.Background(), MustNewEvent(TopicEDRAlert, 1, "b", nil))
		bus.Publish(context.Background(), MustNewEvent(TopicScanStarted, 1, "c", nil))

		select {
		case <-done:
			got := count.Load()
			if got != 3 {
				t.Errorf("wildcard count = %d, want 3", got)
			}
		case <-time.After(2 * time.Second):
			t.Errorf("timed out, wildcard count = %d, want 3", count.Load())
		}
	})
}

func TestMultipleHandlers(t *testing.T) {
	t.Run("both handlers fire for same topic", func(t *testing.T) {
		t.Helper()
		bus := New(WithBufferSize(16), WithWorkers(1))
		var count atomic.Int64
		done := make(chan struct{})

		handler := func(_ context.Context, e Event) error {
			if count.Add(1) == 2 {
				close(done)
			}
			return nil
		}
		bus.Subscribe(TopicIncidentCreated, handler)
		bus.Subscribe(TopicIncidentCreated, handler)
		bus.Start()
		defer bus.Stop()

		bus.Publish(context.Background(), MustNewEvent(TopicIncidentCreated, 1, "src", nil))

		select {
		case <-done:
			got := count.Load()
			if got != 2 {
				t.Errorf("handler count = %d, want 2", got)
			}
		case <-time.After(2 * time.Second):
			t.Errorf("timed out, handler count = %d, want 2", count.Load())
		}
	})
}

func TestHandlerError(t *testing.T) {
	t.Run("bus continues after handler error", func(t *testing.T) {
		t.Helper()
		bus := New(WithBufferSize(16), WithWorkers(1))
		got := make(chan Event, 1)

		bus.Subscribe(TopicEDRAlert, func(_ context.Context, e Event) error {
			return errors.New("boom")
		})
		bus.Subscribe(TopicScanCompleted, func(_ context.Context, e Event) error {
			got <- e
			return nil
		})
		bus.Start()
		defer bus.Stop()

		bus.Publish(context.Background(), MustNewEvent(TopicEDRAlert, 1, "edr", nil))
		bus.Publish(context.Background(), MustNewEvent(TopicScanCompleted, 1, "scanner", nil))

		select {
		case received := <-got:
			if received.Topic != TopicScanCompleted {
				t.Errorf("Topic = %q, want %q", received.Topic, TopicScanCompleted)
			}
		case <-time.After(2 * time.Second):
			t.Error("timed out, bus stopped after handler error")
		}
	})
}

func TestBufferFull(t *testing.T) {
	t.Run("publish does not block when buffer full", func(t *testing.T) {
		t.Helper()
		bus := New(WithBufferSize(2), WithWorkers(0)) // 0 workers = nobody draining
		// Don't start workers so channel stays full.

		done := make(chan struct{})
		go func() {
			for i := 0; i < 10; i++ {
				bus.Publish(context.Background(), MustNewEvent(TopicAgentHeartbeat, 1, "agent", nil))
			}
			close(done)
		}()

		select {
		case <-done:
			// success: publish didn't block
		case <-time.After(2 * time.Second):
			t.Error("publish blocked on full buffer")
		}
	})
}

func TestStartStop(t *testing.T) {
	t.Run("clean shutdown", func(t *testing.T) {
		t.Helper()
		bus := New(WithBufferSize(16), WithWorkers(4))
		var count atomic.Int64
		var wg sync.WaitGroup
		wg.Add(1)

		bus.Subscribe(TopicConfigChanged, func(_ context.Context, e Event) error {
			count.Add(1)
			return nil
		})
		bus.Start()

		bus.Publish(context.Background(), MustNewEvent(TopicConfigChanged, 1, "admin", nil))

		// Give worker time to process.
		go func() {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				if count.Load() > 0 {
					return
				}
				time.Sleep(50 * time.Millisecond)
			}
		}()
		wg.Wait()

		// Stop should not hang.
		stopped := make(chan struct{})
		go func() {
			bus.Stop()
			close(stopped)
		}()

		select {
		case <-stopped:
			// clean shutdown
		case <-time.After(2 * time.Second):
			t.Error("Stop() did not return in time")
		}
	})
}

func TestNewEvent(t *testing.T) {
	tests := []struct {
		name    string
		topic   string
		tenant  int64
		source  string
		payload any
		wantErr bool
	}{
		{
			name:    "simple map payload",
			topic:   TopicFindingCreated,
			tenant:  42,
			source:  "scanner",
			payload: map[string]string{"severity": "high"},
		},
		{
			name:    "nil payload",
			topic:   TopicScanStarted,
			tenant:  1,
			source:  "cli",
			payload: nil,
		},
		{
			name:    "unmarshalable payload",
			topic:   TopicEDRAlert,
			tenant:  1,
			source:  "edr",
			payload: make(chan int),
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			evt, err := NewEvent(tc.topic, tc.tenant, tc.source, tc.payload)
			if tc.wantErr {
				if err == nil {
					t.Error("NewEvent() error = nil, want error")
				}
				return
			}
			if err != nil {
				t.Errorf("NewEvent() error = %v, want nil", err)
				return
			}
			if evt.Topic != tc.topic {
				t.Errorf("Topic = %q, want %q", evt.Topic, tc.topic)
			}
			if evt.TenantID != tc.tenant {
				t.Errorf("TenantID = %d, want %d", evt.TenantID, tc.tenant)
			}
			if evt.Timestamp.IsZero() {
				t.Error("Timestamp is zero")
			}
			if tc.payload != nil {
				var decoded map[string]string
				if err := json.Unmarshal(evt.Payload, &decoded); err != nil {
					t.Errorf("Payload unmarshal error: %v", err)
				}
			}
		})
	}
}

func TestNoSubscribers(t *testing.T) {
	t.Run("publish with no handlers does not panic", func(t *testing.T) {
		t.Helper()
		bus := New(WithBufferSize(16), WithWorkers(1))
		bus.Start()
		defer bus.Stop()

		// Should not panic.
		bus.Publish(context.Background(), MustNewEvent(TopicAuthLogin, 1, "auth", nil))

		// Give worker time to process the event with no handlers.
		time.Sleep(100 * time.Millisecond)
	})
}
