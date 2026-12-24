//go:build linux || darwin

package store

import (
	"context"
	"errors"
	"github.com/saintzeroday/zds-core/pkg/execution"
	"testing"
)

const hostImage = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

type hostRecorder struct{ events []execution.Event }

func (r *hostRecorder) Record(e execution.Event) error { r.events = append(r.events, e); return nil }

type hostBackend struct {
	createCalls, destroyCalls             int
	admission                             *HostAdmission
	created, live, pending, fenced        bool
	delayed, fenceFails, identityMismatch bool
}

func (b *hostBackend) Name() string                                    { return "local-container" }
func (b *hostBackend) Check(context.Context, execution.TaskSpec) error { return nil }
func (b *hostBackend) PlannedEnvironment(t execution.TaskSpec) (execution.ExecutionEnvironment, error) {
	return execution.ExecutionEnvironment{ID: "generated-env", Backend: b.Name(), Image: t.Image}, nil
}
func (b *hostBackend) Create(ctx context.Context, t execution.TaskSpec) (execution.ExecutionEnvironment, error) {
	b.createCalls++
	rows, err := b.admission.Reservations(ctx)
	if err != nil || len(rows) != 1 || rows[0].Environment.ID != "generated-env" {
		return execution.ExecutionEnvironment{}, errors.New("create before committed binding")
	}
	b.created = true
	e, _ := b.PlannedEnvironment(t)
	if b.identityMismatch {
		e.ID = "unexpected-env"
		return e, nil
	}
	if b.delayed {
		b.pending = true
		return e, context.DeadlineExceeded
	}
	b.live = true
	return e, nil
}
func (b *hostBackend) Start(context.Context, execution.ExecutionEnvironment) error { return nil }
func (b *hostBackend) Execute(context.Context, execution.ExecutionEnvironment, execution.Command, int) (execution.CommandResult, error) {
	return execution.CommandResult{}, nil
}
func (b *hostBackend) Upload(context.Context, execution.ExecutionEnvironment, string, []byte) error {
	return nil
}
func (b *hostBackend) Download(context.Context, execution.ExecutionEnvironment, string, int) ([]byte, error) {
	return nil, nil
}
func (b *hostBackend) Stop(context.Context, execution.ExecutionEnvironment) error { return nil }

// Ordinary destruction reports absence while delayed work remains possible.
func (b *hostBackend) Destroy(context.Context, execution.ExecutionEnvironment) error {
	b.live = false
	return nil
}
func (b *hostBackend) Status(context.Context, execution.ExecutionEnvironment) (string, error) {
	return "absent", nil
}
func (b *hostBackend) completeDelayed() {
	if b.pending && !b.fenced {
		b.live = true
	}
	b.pending = false
}

type hostFencedBackend struct{ *hostBackend }

func (b *hostFencedBackend) DestroyFenced(context.Context, execution.ExecutionEnvironment) error {
	b.destroyCalls++
	if b.fenceFails {
		return errors.New("pending runtime dispatch cannot be fenced")
	}
	b.fenced = true
	b.pending = false
	b.live = false
	return nil
}
func hostManager(t *testing.T, b execution.Backend) (*execution.Manager, execution.TaskSpec) {
	t.Helper()
	task := hostTask()
	task.WorkerID = "synthetic-worker"
	task.WorkerRole = "fixture"
	task.Backend = b.Name()
	task.Image = hostImage
	task.Command = execution.Command{Argv: []string{"true"}}
	task.Capabilities = execution.CapabilityPolicy{Shell: true, Network: execution.NetworkPolicy{Mode: "offline"}}
	task.Validation = []execution.Validation{{Name: "synthetic-check", Command: task.Command}}
	g, err := execution.NewGuardian(execution.Policy{Version: "v1", TenantID: task.TenantID, TaskID: task.TaskID, Backend: b.Name(), Images: []string{hostImage}, Max: task.Limits, Shell: true, Validation: task.Validation})
	if err != nil {
		t.Fatal(err)
	}
	m, err := execution.NewManager(g, &hostRecorder{}, b)
	if err != nil {
		t.Fatal(err)
	}
	return m, task
}
func TestHostAdmissionManagerRequiresFencedCleanup(t *testing.T) {
	_, h, _ := hostFixture(t, oneHostCapacity(), 0)
	b := &hostBackend{admission: h}
	m, task := hostManager(t, b)
	if _, err := m.RunWithAdmission(context.Background(), task, h); !errors.Is(err, execution.ErrUnsupported) {
		t.Fatal(err)
	}
	if b.created {
		t.Fatal("unfenced backend created")
	}
	if len(hostRows(t, h)) != 0 {
		t.Fatal("pre-create refusal retained")
	}
}
func TestHostAdmissionManagerCleanupAndDelayedDispatch(t *testing.T) {
	for _, tc := range []struct {
		name                               string
		delayed, fails, mismatch, retained bool
	}{{"success", false, false, false, false}, {"delayed-fenced", true, false, false, false}, {"delayed-unknown", true, true, false, true}, {"identity-mismatch", false, false, true, true}} {
		t.Run(tc.name, func(t *testing.T) {
			_, h, _ := hostFixture(t, oneHostCapacity(), 0)
			base := &hostBackend{admission: h, delayed: tc.delayed, fenceFails: tc.fails, identityMismatch: tc.mismatch}
			b := &hostFencedBackend{base}
			m, task := hostManager(t, b)
			result, err := m.RunWithAdmission(context.Background(), task, h)
			if !tc.delayed && !tc.mismatch && err != nil {
				t.Fatal(err)
			}
			rows := hostRows(t, h)
			if (len(rows) == 1) != tc.retained {
				t.Fatalf("rows=%v err=%v", rows, err)
			}
			// Finish an already-issued operation after Manager returns. A failed fence
			// must keep capacity charged even when the delayed work materializes.
			base.completeDelayed()
			if tc.retained {
				if _, err := h.Reserve(context.Background(), task); !errors.Is(err, execution.ErrCapacity) {
					t.Fatalf("reclaimed while dispatch possible: %v", err)
				}
				if result.CleanupError == "" {
					t.Fatal("cleanup uncertainty hidden")
				}
			}
			if tc.mismatch {
				called := false
				err = h.Reconcile(context.Background(), rows[0].ID, hostReconcilerFunc(func(context.Context, HostReservation) error { called = true; return nil }))
				if !errors.Is(err, ErrRecoveryRequired) || called || len(hostRows(t, h)) != 1 {
					t.Fatalf("mismatch reclaimed with planned-only proof: err=%v called=%v", err, called)
				}
			}
			if tc.delayed && !tc.fails && base.live {
				t.Fatal("delayed work materialized after successful fence")
			}
			if tc.delayed && tc.fails && !base.live {
				t.Fatal("fixture did not materialize delayed work")
			}
		})
	}
}

func TestHostAdmissionManagerDuplicateEnvironmentCannotDestroyOwner(t *testing.T) {
	capacity := oneHostCapacity()
	capacity.CPUs *= 2
	capacity.MemoryMiB *= 2
	capacity.WorkspaceMiB *= 2
	capacity.Tasks = 2
	_, h, _ := hostFixture(t, capacity, 0)
	base := &hostBackend{admission: h}
	backend := &hostFencedBackend{base}
	second, task := hostManager(t, backend)
	original, err := h.Reserve(context.Background(), task)
	if err != nil {
		t.Fatal(err)
	}
	defer hostRelease(t, original)
	expected, err := base.PlannedEnvironment(task)
	if err != nil {
		t.Fatal(err)
	}
	if err := original.BindEnvironment(context.Background(), expected); err != nil {
		t.Fatal(err)
	}
	if err := original.ConfirmEnvironment(context.Background()); err != nil {
		t.Fatal(err)
	}
	before := hostRows(t, h)
	if _, err := second.RunWithAdmission(context.Background(), task, h); err == nil {
		t.Fatal("duplicate active environment admitted")
	}
	if base.createCalls != 0 || base.destroyCalls != 0 {
		t.Fatalf("duplicate touched owner: create=%d destroy=%d", base.createCalls, base.destroyCalls)
	}
	after := hostRows(t, h)
	if len(after) != 1 || after[0].ID != before[0].ID || after[0].Environment != expected || !after[0].IdentityConfirmed {
		t.Fatalf("original owner changed: %v", after)
	}
}
