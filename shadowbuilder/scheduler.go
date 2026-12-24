package shadowbuilder

import (
	"context"
	"time"
)

// ScanFunc runs one recurring discovery cycle (external + endpoint ingest is
// push-based) for a tenant and returns the diff so the caller can alert on drift.
type ScanFunc func(ctx context.Context) (DiffResult, error)

// StaleFunc re-prompts stale intake (flags self-reports not re-confirmed within
// the configured window). Returns the number flagged.
type StaleFunc func(ctx context.Context) (int64, error)

// Scheduler drives continuous discovery: it runs a scan cycle and a stale-intake
// sweep on a fixed interval until the context is cancelled. Coverage is never
// "done" — the view reflects current state, not a one-time snapshot.
//
// It deliberately wraps caller-supplied closures (which hold the DB and scope)
// rather than importing the store, keeping this package free of persistence
// dependencies and trivially testable.
type Scheduler struct {
	Interval time.Duration
	Scan     ScanFunc
	Stale    StaleFunc

	// OnDrift, if set, is invoked for each drift event surfaced by a cycle.
	OnDrift func(DriftEvent)
}

// Run blocks, executing one cycle immediately and then every Interval until ctx
// is cancelled. Errors from a single cycle are non-fatal; the loop continues.
func (s *Scheduler) Run(ctx context.Context) {
	if s.Interval <= 0 {
		s.Interval = time.Hour
	}
	s.runOnce(ctx)
	ticker := time.NewTicker(s.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.runOnce(ctx)
		}
	}
}

func (s *Scheduler) runOnce(ctx context.Context) {
	if s.Scan != nil {
		if diff, err := s.Scan(ctx); err == nil && s.OnDrift != nil {
			for _, d := range diff.Drift {
				s.OnDrift(d)
			}
		}
	}
	if s.Stale != nil {
		_, _ = s.Stale(ctx)
	}
}
