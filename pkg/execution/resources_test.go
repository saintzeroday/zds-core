package execution

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

func TestResourcePoolAtomicAdmissionAndIdempotentRelease(t *testing.T) {
	l := DefaultLimits()
	max := Capacity{CPUs: 2, MemoryMiB: 1024, WorkspaceMiB: 256, Tasks: 2}
	p, err := NewResourcePool(max)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	var releases []func()
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, err := p.reserve(l)
			if errors.Is(err, ErrCapacity) {
				return
			}
			if err != nil {
				t.Error(err)
				return
			}
			mu.Lock()
			releases = append(releases, r)
			mu.Unlock()
		}()
	}
	wg.Wait()
	if len(releases) != 2 || p.Available().Tasks != 0 {
		t.Fatalf("admitted=%d available=%+v", len(releases), p.Available())
	}
	for _, release := range releases {
		release()
		release()
	}
	if p.Available() != max {
		t.Fatalf("leaked reservation: %+v", p.Available())
	}
	bad := l
	bad.MemoryMiB = 0
	if _, err := p.reserve(bad); err == nil {
		t.Fatal("invalid request admitted")
	}
}

func TestResourcePoolManagerFailureCleanupAndEvidence(t *testing.T) {
	for _, failure := range []string{"", "check", "create", "start", "execute", "destroy"} {
		t.Run(failure, func(t *testing.T) {
			policy, task := fixture(t)
			max := Capacity{CPUs: 1, MemoryMiB: 512, WorkspaceMiB: 128, Tasks: 1}
			pool, err := NewResourcePool(max)
			if err != nil {
				t.Fatal(err)
			}
			backend := &testBackend{fail: failure}
			recorder := &memoryRecorder{}
			manager := managerFixture(t, policy, recorder, backend)
			result, err := manager.RunWithResources(context.Background(), task, pool)
			if failure == "" && err != nil {
				t.Fatal(err)
			}
			if failure != "" && err == nil {
				t.Fatal("expected failure")
			}
			if failure == "destroy" {
				if pool.Available().Tasks != 0 || result.CleanupError == "" {
					t.Fatal("uncertain live environment released its reservation")
				}
			} else if pool.Available() != max {
				t.Fatalf("leak after %s: %+v", failure, pool.Available())
			}
		})
	}
}

func TestResourcePoolRejectsBeforeBackendAndDoesNotAuthorize(t *testing.T) {
	policy, task := fixture(t)
	pool, _ := NewResourcePool(Capacity{CPUs: 1, MemoryMiB: 512, WorkspaceMiB: 128, Tasks: 1})
	release, err := pool.reserve(task.Limits)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	b := &testBackend{}
	m := managerFixture(t, policy, &memoryRecorder{}, b)
	_, err = m.RunWithResources(context.Background(), task, pool)
	if !errors.Is(err, ErrCapacity) || len(b.calls) != 0 {
		t.Fatalf("err=%v calls=%v", err, b.calls)
	}
	release()
	task.Capabilities.Network.Mode = "internet"
	m = managerFixture(t, policy, &memoryRecorder{}, b)
	if _, err = m.RunWithResources(context.Background(), task, pool); !errors.Is(err, ErrDenied) {
		t.Fatalf("capacity widened policy: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, task = fixture(t)
	m = managerFixture(t, policy, &memoryRecorder{}, b)
	if _, err = m.RunWithResources(ctx, task, pool); !errors.Is(err, context.Canceled) || len(b.calls) != 0 {
		t.Fatalf("cancel: err=%v calls=%v", err, b.calls)
	}
}

func BenchmarkResourcePoolReserveRelease(b *testing.B) {
	p, _ := NewResourcePool(Capacity{CPUs: 4, MemoryMiB: 2048, WorkspaceMiB: 512, Tasks: 4})
	l := DefaultLimits()
	b.ReportAllocs()
	for b.Loop() {
		release, err := p.reserve(l)
		if err != nil {
			b.Fatal(err)
		}
		release()
	}
}

type cleanupBlockingBackend struct {
	testBackend
	entered chan struct{}
	release <-chan struct{}
}

func (b *cleanupBlockingBackend) Destroy(ctx context.Context, e ExecutionEnvironment) error {
	close(b.entered)
	select {
	case <-b.release:
		return b.testBackend.Destroy(ctx, e)
	case <-ctx.Done():
		return ctx.Err()
	}
}

func TestResourcePoolHoldsReservationUntilCleanupCompletes(t *testing.T) {
	policy, task := fixture(t)
	pool, _ := NewResourcePool(Capacity{CPUs: 1, MemoryMiB: 512, WorkspaceMiB: 128, Tasks: 1})
	releaseCleanup := make(chan struct{})
	b := &cleanupBlockingBackend{entered: make(chan struct{}), release: releaseCleanup}
	g, err := NewGuardian(policy)
	if err != nil {
		t.Fatal(err)
	}
	m, err := NewManager(g, &memoryRecorder{}, b)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := m.RunWithResources(context.Background(), task, pool); done <- err }()
	select {
	case <-b.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("cleanup did not start")
	}
	if pool.Available().Tasks != 0 {
		t.Fatal("released capacity while cleanup still running")
	}
	close(releaseCleanup)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if pool.Available().Tasks != 1 {
		t.Fatal("reservation not released after cleanup")
	}
}

func BenchmarkManagerResourceAdmission(b *testing.B) {
	l := DefaultLimits()
	v := []Validation{{Name: "check", Command: Command{Argv: []string{"true"}}}}
	p := Policy{Version: "v1", TenantID: 1, TaskID: "task", Backend: "local-container", Images: []string{testImage}, Max: l, Shell: true, Validation: v}
	task := TaskSpec{TaskID: p.TaskID, TenantID: p.TenantID, WorkerID: "worker", WorkerRole: "coder", Backend: p.Backend, Image: testImage, Limits: l, Capabilities: CapabilityPolicy{Shell: true, Network: NetworkPolicy{Mode: "offline"}}, Command: Command{Argv: []string{"true"}}, Validation: v}
	g, err := NewGuardian(p)
	if err != nil {
		b.Fatal(err)
	}
	for _, withPool := range []bool{false, true} {
		b.Run(map[bool]string{false: "existing-path", true: "shared-pool"}[withPool], func(b *testing.B) {
			var pool *ResourcePool
			if withPool {
				pool, _ = NewResourcePool(Capacity{CPUs: 1, MemoryMiB: 512, WorkspaceMiB: 128, Tasks: 1})
			}
			b.ReportAllocs()
			for b.Loop() {
				m, err := NewManager(g, &memoryRecorder{}, &testBackend{})
				if err != nil {
					b.Fatal(err)
				}
				if _, err = m.RunWithResources(context.Background(), task, pool); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
