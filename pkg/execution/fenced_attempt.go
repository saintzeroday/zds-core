package execution

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
)

// FencedAttemptContainerBackend owns one direct rootless Podman attempt. Failed
// controls permanently prevent release proof; crash recovery stays separate.
// Default CLI/backend wiring is unchanged; trusted wiring explicitly opts in.
type FencedAttemptContainerBackend struct {
	closing                      atomic.Bool
	inner                        *AttemptContainerBackend
	gate                         chan struct{}
	sealed, uncertain, destroyed bool
}

// NewFencedAttemptContainerBackend hides raw runtime aliases. Construct below
// Guardian/admission, as with the existing lazy protocol factory.
func NewFencedAttemptContainerBackend(dir string, p PreparedReceipt) (*FencedAttemptContainerBackend, error) {
	local, err := NewLocalContainerBackend(dir)
	if err != nil {
		return nil, err
	}
	attempt, err := NewAttemptContainerBackend(local, p)
	if err != nil {
		return nil, err
	}
	return newFencedAttemptContainerBackend(attempt), nil
}
func newFencedAttemptContainerBackend(inner *AttemptContainerBackend) *FencedAttemptContainerBackend {
	b := &FencedAttemptContainerBackend{inner: inner, gate: make(chan struct{}, 1)}
	b.gate <- struct{}{}
	return b
}
func (b *FencedAttemptContainerBackend) Name() string { return b.inner.Name() }
func (b *FencedAttemptContainerBackend) acquire(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-b.gate:
		return nil
	}
}
func (b *FencedAttemptContainerBackend) leave() { b.gate <- struct{}{} }
func (b *FencedAttemptContainerBackend) operation(ctx context.Context, e *ExecutionEnvironment, fn func() error) error {
	if err := b.acquire(ctx); err != nil {
		return err
	}
	defer b.leave()
	if err := ctx.Err(); err != nil {
		return err
	}
	if b.closing.Load() {
		return fmt.Errorf("%w: attempt dispatch sealed", ErrDenied)
	}
	if e != nil && *e != b.inner.identity {
		return ErrDenied
	}
	err := fn()
	if err != nil || ctx.Err() != nil {
		b.uncertain = true
	}
	return errors.Join(err, ctx.Err())
}
func (b *FencedAttemptContainerBackend) Check(ctx context.Context, t TaskSpec) error {
	return b.operation(ctx, nil, func() error {
		if err := b.inner.Check(ctx, t); err != nil {
			return err
		}
		r, err := b.inner.call(ctx, []string{"rm", "--help"}, nil, 65536)
		if err != nil {
			return err
		}
		if r.ExitCode != 0 || r.Truncated || !hasHelpFlag(r.Stdout, "--time") {
			return fmt.Errorf("%w: bounded container destruction unavailable", ErrUnsupported)
		}
		return nil
	})
}
func (b *FencedAttemptContainerBackend) PlannedEnvironment(t TaskSpec) (ExecutionEnvironment, error) {
	// The context-free identity lookup never waits behind or dispatches controls.
	select {
	case <-b.gate:
		defer b.leave()
	default:
		return ExecutionEnvironment{}, fmt.Errorf("attempt control in progress")
	}
	if b.closing.Load() {
		return ExecutionEnvironment{}, ErrDenied
	}
	return b.inner.PlannedEnvironment(t)
}
func (b *FencedAttemptContainerBackend) Create(ctx context.Context, t TaskSpec) (e ExecutionEnvironment, err error) {
	err = b.operation(ctx, nil, func() error {
		var callErr error
		e, callErr = b.inner.Create(ctx, t)
		if callErr == nil && e != b.inner.identity {
			return fmt.Errorf("attempt identity mismatch")
		}
		return callErr
	})
	return e, err
}
func (b *FencedAttemptContainerBackend) Start(ctx context.Context, e ExecutionEnvironment) error {
	return b.operation(ctx, &e, func() error { return b.inner.Start(ctx, e) })
}
func (b *FencedAttemptContainerBackend) Upload(ctx context.Context, e ExecutionEnvironment, n string, d []byte) error {
	return b.operation(ctx, &e, func() error { return b.inner.Upload(ctx, e, n, d) })
}
func (b *FencedAttemptContainerBackend) Execute(ctx context.Context, e ExecutionEnvironment, c Command, limit int) (r CommandResult, err error) {
	err = b.operation(ctx, &e, func() error {
		var callErr error
		r, callErr = b.inner.Execute(ctx, e, c, limit)
		if r.ExitCode != 0 || r.Truncated {
			b.uncertain = true
		}
		return callErr
	})
	return r, err
}
func (b *FencedAttemptContainerBackend) Download(ctx context.Context, e ExecutionEnvironment, n string, limit int) (data []byte, err error) {
	err = b.operation(ctx, &e, func() error { var callErr error; data, callErr = b.inner.Download(ctx, e, n, limit); return callErr })
	return data, err
}
func (b *FencedAttemptContainerBackend) Stop(ctx context.Context, e ExecutionEnvironment) error {
	return b.operation(ctx, &e, func() error { return b.inner.Stop(ctx, e) })
}
func (b *FencedAttemptContainerBackend) Status(ctx context.Context, e ExecutionEnvironment) (status string, err error) {
	err = b.operation(ctx, &e, func() error { var callErr error; status, callErr = b.inner.Status(ctx, e); return callErr })
	return status, err
}
func (b *FencedAttemptContainerBackend) Destroy(ctx context.Context, e ExecutionEnvironment) error {
	return b.DestroyFenced(ctx, e)
}
func (b *FencedAttemptContainerBackend) DestroyFenced(ctx context.Context, e ExecutionEnvironment) error {
	if e != b.inner.identity {
		return ErrDenied
	}
	b.closing.Store(true)
	if err := b.acquire(ctx); err != nil {
		return err
	}
	defer b.leave()
	if e != b.inner.identity {
		return ErrDenied
	}
	if b.sealed {
		if b.destroyed {
			return nil
		}
		return fmt.Errorf("attempt destruction remains uncertain")
	}
	// Taking the gate joins prior synchronous controls; sealing denies future ones.
	// An uncertain history cannot be repaired by one later absence observation.
	b.sealed = true
	priorUncertain := b.uncertain
	owned, err := b.inner.owned(ctx, e)
	if err == nil && owned {
		err = b.inner.control(ctx, "rm", "--force", "--ignore", "--time=0", e.ID)
	}
	if err == nil {
		var present bool
		present, err = b.inner.owned(ctx, e)
		if err == nil && present {
			err = fmt.Errorf("attempt environment remains after destruction")
		}
	}
	if err != nil || ctx.Err() != nil {
		b.uncertain = true
		return errors.Join(err, ctx.Err())
	}
	if priorUncertain {
		return fmt.Errorf("attempt runtime controls were not all verified complete")
	}
	b.destroyed = true
	return nil
}
