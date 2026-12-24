package shadowbuilder

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func TestSchedulerRunsCyclesAndDrift(t *testing.T) {
	var scans, stales, drifts int32

	sched := &Scheduler{
		Interval: 10 * time.Millisecond,
		Scan: func(_ context.Context) (DiffResult, error) {
			atomic.AddInt32(&scans, 1)
			return DiffResult{Drift: []DriftEvent{{Kind: DriftAuthWeakened}}}, nil
		},
		Stale: func(_ context.Context) (int64, error) {
			atomic.AddInt32(&stales, 1)
			return 0, nil
		},
		OnDrift: func(DriftEvent) { atomic.AddInt32(&drifts, 1) },
	}

	ctx, cancel := context.WithTimeout(context.Background(), 55*time.Millisecond)
	defer cancel()
	sched.Run(ctx)

	// One immediate cycle + several ticked cycles.
	if atomic.LoadInt32(&scans) < 2 {
		t.Errorf("scans = %d, want >= 2", scans)
	}
	if atomic.LoadInt32(&stales) < 2 {
		t.Errorf("stale sweeps = %d, want >= 2", stales)
	}
	if atomic.LoadInt32(&drifts) < int32(atomic.LoadInt32(&scans)) {
		t.Errorf("drift callbacks = %d, want one per scan (%d)", drifts, scans)
	}
}
