package execution

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

type fencedControlRunner struct {
	mu                                 sync.Mutex
	calls                              []process
	existing, createUncertain, rmFails bool
	ownership, image                   string
	createEntered                      chan struct{}
	createRelease                      <-chan struct{}
}

func (r *fencedControlRunner) Run(ctx context.Context, p process) (CommandResult, error) {
	r.mu.Lock()
	r.calls = append(r.calls, p)
	a := strings.Join(p.Args, " ")
	switch {
	case strings.Contains(a, "info --format"):
		r.mu.Unlock()
		return CommandResult{Stdout: "true v2"}, nil
	case strings.Contains(a, "create --help"):
		r.mu.Unlock()
		return CommandResult{Stdout: "--timeout uint --stop-timeout uint --label string"}, nil
	case strings.Contains(a, "rm --help"):
		r.mu.Unlock()
		return CommandResult{Stdout: "--time int"}, nil
	case strings.Contains(a, "container exists"):
		exists := r.existing
		r.mu.Unlock()
		if exists {
			return CommandResult{}, nil
		}
		return CommandResult{ExitCode: 1}, nil
	case strings.Contains(a, "inspect --format"):
		out := r.ownership + " " + r.image
		r.mu.Unlock()
		return CommandResult{Stdout: out}, nil
	case strings.Contains(a, "create --name"):
		entered, release, uncertain := r.createEntered, r.createRelease, r.createUncertain
		r.mu.Unlock()
		if entered != nil {
			close(entered)
			<-release
		}
		if uncertain {
			return CommandResult{}, context.Canceled
		}
		r.mu.Lock()
		r.existing = true
		r.mu.Unlock()
		return CommandResult{}, nil
	case strings.Contains(a, "rm --force"):
		if r.rmFails {
			r.mu.Unlock()
			return CommandResult{}, errors.New("synthetic destroy failure")
		}
		r.existing = false
		r.mu.Unlock()
		return CommandResult{}, nil
	default:
		r.mu.Unlock()
		return CommandResult{}, nil
	}
}
func fencedAttemptFixture(t *testing.T) (*FencedAttemptContainerBackend, *fencedControlRunner, TaskSpec) {
	t.Helper()
	s, _, task := preparedFixture(t)
	r := &fencedControlRunner{ownership: s.Prepared.OwnershipDigest, image: task.Image}
	inner, err := NewAttemptContainerBackend(&LocalContainerBackend{run: r, state: "/private/generated-runtime"}, s.Prepared)
	if err != nil {
		t.Fatal(err)
	}
	return newFencedAttemptContainerBackend(inner), r, task
}
func (r *fencedControlRunner) count() int { r.mu.Lock(); defer r.mu.Unlock(); return len(r.calls) }
func TestFencedAttemptHealthyCleanupSealsAllControls(t *testing.T) {
	b, r, task := fencedAttemptFixture(t)
	ctx := context.Background()
	if err := b.Check(ctx, task); err != nil {
		t.Fatal(err)
	}
	e, err := b.Create(ctx, task)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Start(ctx, e); err != nil {
		t.Fatal(err)
	}
	if err := b.DestroyFenced(ctx, e); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	removed := false
	for _, call := range r.calls {
		if strings.Contains(strings.Join(call.Args, " "), "rm --force --ignore --time=0 "+e.ID) {
			removed = true
		}
	}
	r.mu.Unlock()
	if !removed {
		t.Fatal("owned bounded force removal not issued")
	}
	before := r.count()
	if _, err := b.Create(ctx, task); !errors.Is(err, ErrDenied) {
		t.Fatal(err)
	}
	if err := b.Start(ctx, e); !errors.Is(err, ErrDenied) {
		t.Fatal(err)
	}
	if _, err := b.Execute(ctx, e, task.Command, 1024); !errors.Is(err, ErrDenied) {
		t.Fatal(err)
	}
	if _, err := b.PlannedEnvironment(task); !errors.Is(err, ErrDenied) {
		t.Fatal(err)
	}
	if r.count() != before {
		t.Fatal("sealed dispatch reached runtime")
	}
	if err := b.DestroyFenced(ctx, e); err != nil {
		t.Fatal(err)
	}
}
func TestFencedAttemptUncertainCreateCannotBecomeHealthyByAbsence(t *testing.T) {
	b, r, task := fencedAttemptFixture(t)
	r.createUncertain = true
	e, err := b.Create(context.Background(), task)
	if !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if err := b.DestroyFenced(context.Background(), e); err == nil {
		t.Fatal("single absence laundered uncertain control")
	}
	r.mu.Lock()
	r.existing = true
	r.mu.Unlock()
	if err := b.Start(context.Background(), e); !errors.Is(err, ErrDenied) {
		t.Fatal(err)
	}
	if err := b.DestroyFenced(context.Background(), e); err == nil {
		t.Fatal("uncertainty reset on retry")
	}
}
func TestFencedAttemptOwnershipAndDestroyFailure(t *testing.T) {
	for _, foreign := range []bool{false, true} {
		t.Run(map[bool]string{false: "destroy-failure", true: "foreign-owner"}[foreign], func(t *testing.T) {
			b, r, task := fencedAttemptFixture(t)
			e, err := b.Create(context.Background(), task)
			if err != nil {
				t.Fatal(err)
			}
			if foreign {
				r.ownership = "foreign"
			} else {
				r.rmFails = true
			}
			before := r.count()
			if err := b.DestroyFenced(context.Background(), e); err == nil {
				t.Fatal("cleanup uncertainty accepted")
			}
			if foreign {
				r.mu.Lock()
				for _, call := range r.calls[before:] {
					if strings.Contains(strings.Join(call.Args, " "), "rm --force") {
						t.Error("foreign environment removed")
					}
				}
				r.mu.Unlock()
			}
			if err := b.Start(context.Background(), e); !errors.Is(err, ErrDenied) {
				t.Fatal(err)
			}
		})
	}
}
func TestFencedAttemptInflightControlCancellationAndPermanentClosure(t *testing.T) {
	b, r, task := fencedAttemptFixture(t)
	entered, release := make(chan struct{}), make(chan struct{})
	r.createEntered = entered
	r.createRelease = release
	done := make(chan error, 1)
	go func() { _, err := b.Create(context.Background(), task); done <- err }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("create did not enter")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if err := b.DestroyFenced(ctx, b.inner.identity); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	before := r.count()
	if err := b.Start(context.Background(), b.inner.identity); !errors.Is(err, ErrDenied) {
		t.Fatal(err)
	}
	if r.count() != before {
		t.Fatal("closure did not fence late start")
	}
	if err := b.DestroyFenced(context.Background(), b.inner.identity); err != nil {
		t.Fatal(err)
	}
}
