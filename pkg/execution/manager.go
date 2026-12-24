package execution

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"
	"unicode/utf8"
)

// Manager is one task-scoped compute handle. Existing workflows/queues own
// scheduling. A single-use handle prevents duplicate/replayed execution and
// bounds concurrent work without introducing another queue.
type Manager struct {
	mu       sync.Mutex
	used     bool
	guardian *Guardian
	backends map[string]Backend
	recorder Recorder
}

func NewManager(g *Guardian, r Recorder, backends ...Backend) (*Manager, error) {
	if g == nil || r == nil {
		return nil, fmt.Errorf("guardian and evidence recorder are required")
	}
	m := &Manager{guardian: g, recorder: r, backends: map[string]Backend{}}
	for _, b := range backends {
		if b == nil || m.backends[b.Name()] != nil {
			return nil, fmt.Errorf("invalid or duplicate backend")
		}
		m.backends[b.Name()] = b
	}
	return m, nil
}

// Authorize records a typed request independently of worker output. An approval
// outcome never runs an operation. Approval resolution needs an authenticated
// control-plane path; conversational "yes" and task booleans are not grants.
func (m *Manager) Authorize(r ActionRequest) (Decision, error) {
	d := m.guardian.Decide(r)
	e := Event{Type: "policy.decided", TaskID: m.guardian.policy.TaskID, TenantID: m.guardian.policy.TenantID, At: time.Now().UTC(), Data: d}
	if err := m.recorder.Record(e); err != nil {
		return d, err
	}
	if d.Outcome != Allow {
		return d, decisionError(d)
	}
	return d, nil
}

func (m *Manager) Run(ctx context.Context, task TaskSpec) (result ExecutionResult, runErr error) {
	return m.RunWithResources(ctx, task, nil)
}

// RunWithResources applies optional host-wide admission before backend work.
// Trusted wiring shares one pool across its managers. Legacy Run retains its
// existing behavior. Admission never expands Guardian or backend capabilities.
func (m *Manager) RunWithResources(ctx context.Context, task TaskSpec, pool *ResourcePool) (ExecutionResult, error) {
	return m.run(ctx, task, pool, nil)
}

// RunWithAdmission opts in to trusted durable host admission. The admission
// authority and its shared store are operator wiring, never TaskSpec fields.
func (m *Manager) RunWithAdmission(ctx context.Context, task TaskSpec, admission ResourceAdmission) (ExecutionResult, error) {
	if admission == nil {
		return ExecutionResult{}, fmt.Errorf("resource admission is required")
	}
	return m.run(ctx, task, nil, admission)
}

func (m *Manager) run(ctx context.Context, task TaskSpec, pool *ResourcePool, admission ResourceAdmission) (result ExecutionResult, runErr error) {
	m.mu.Lock()
	if m.used {
		m.mu.Unlock()
		return result, fmt.Errorf("execution manager already used")
	}
	m.used = true
	m.mu.Unlock()
	// Snapshot input before passing it to provider code or recording provenance.
	encoded, err := json.Marshal(task)
	if err != nil {
		return result, err
	}
	if len(encoded) > 12<<20 {
		return result, fmt.Errorf("task exceeds input budget")
	}
	var t TaskSpec
	if err = json.Unmarshal(encoded, &t); err != nil {
		return result, err
	}
	result = ExecutionResult{TaskID: m.guardian.policy.TaskID, TenantID: m.guardian.policy.TenantID, Status: "failed", Evaluation: "not_run", Approval: "not_requested", StartedAt: time.Now().UTC()}
	emit := func(kind string, data any) error {
		return m.recorder.Record(Event{Type: kind, TaskID: result.TaskID, TenantID: result.TenantID, At: time.Now().UTC(), Data: data})
	}
	defer func() {
		result.Duration = time.Since(result.StartedAt)
		if runErr != nil {
			result.Error = safeText(runErr.Error())
		}
		if errors.Is(runErr, context.Canceled) {
			result.Status = "cancelled"
		}
		if errors.Is(runErr, context.DeadlineExceeded) {
			result.Status = "timed_out"
		}
		if runErr != nil && result.Status == "awaiting_review" {
			result.Status = "failed"
		}
		if err := emit("task.completed", result); err != nil {
			result.Status = "failed"
			runErr = errors.Join(runErr, err)
			result.Error = safeText(runErr.Error())
		}
	}()
	d := m.guardian.Admit(t)
	if err := emit("policy.decided", d); err != nil {
		return result, err
	}
	if d.Outcome != Allow {
		result.Status = "denied"
		return result, decisionError(d)
	}
	// Raw inputs are excluded; record their hashes instead. Prompt/argv and all
	// tool output pass through the same existing credential detector.
	manifest := map[string]string{}
	for name, data := range t.Inputs {
		sum := sha256.Sum256(data)
		manifest[name] = hex.EncodeToString(sum[:])
	}
	if err := emit("task.created", map[string]any{"worker_id": t.WorkerID, "worker_role": t.WorkerRole, "model": safeText(t.Model), "model_provider": safeText(t.ModelProvider), "repository": safeText(t.Repository), "base_revision": t.BaseRevision, "prompt": safeText(t.Prompt), "capabilities": t.Capabilities, "limits": t.Limits, "input_hashes": manifest, "secrets_granted": []string{}}); err != nil {
		return result, err
	}
	b := m.backends[t.Backend]
	if b == nil {
		return result, fmt.Errorf("%w: backend %q is not registered", ErrUnsupported, t.Backend)
	}
	taskCtx, cancel := context.WithTimeout(ctx, time.Duration(t.Limits.TimeoutSeconds)*time.Second)
	defer cancel()
	if err := taskCtx.Err(); err != nil {
		return result, err
	}
	var reservation ResourceReservation
	admissionSafe := true
	if admission != nil {
		reservation, err = admission.Reserve(taskCtx, t)
		if err != nil {
			result.Status = "capacity_unavailable"
			return result, errors.Join(err, emit("resource.denied", map[string]string{"reason": "host admission unavailable"}))
		}
		if reservation == nil {
			return result, fmt.Errorf("resource admission returned no reservation")
		}
		defer func() {
			kind := "resource.retained"
			if admissionSafe {
				cleanupCtx, cc := context.WithTimeout(context.Background(), 5*time.Second)
				err := reservation.Release(cleanupCtx)
				cc()
				if err == nil {
					kind = "resource.released"
				} else {
					runErr = errors.Join(runErr, err)
				}
			}
			runErr = errors.Join(runErr, reservation.Close(), emit(kind, t.Limits))
		}()
		if err := emit("resource.reserved", t.Limits); err != nil {
			return result, err
		}
	}
	if pool != nil {
		release, err := pool.reserve(t.Limits)
		if err != nil {
			result.Status = "capacity_unavailable"
			return result, errors.Join(err, emit("resource.denied", map[string]string{"reason": "host capacity unavailable"}))
		}
		// Registered before environment cleanup so reservations remain held until
		// the cleanup attempt has completed, including cancellation/failure paths.
		defer func() {
			kind := "resource.retained"
			if result.CleanupError == "" {
				release()
				kind = "resource.released"
			}
			if err := emit(kind, pool.Available()); err != nil {
				runErr = errors.Join(runErr, err)
			}
		}()
		if err := emit("resource.reserved", t.Limits); err != nil {
			return result, err
		}
	}
	if err := b.Check(taskCtx, t); err != nil {
		return result, err
	}
	var fenced FencedEnvironmentBackend
	if reservation != nil {
		var ok bool
		fenced, ok = b.(FencedEnvironmentBackend)
		if !ok {
			return result, fmt.Errorf("%w: durable admission requires fenced destruction", ErrUnsupported)
		}
	}
	var identity ExecutionEnvironment
	if planned, ok := b.(PlannedEnvironmentBackend); ok {
		identity, err = planned.PlannedEnvironment(t)
		if err != nil {
			return result, err
		}
		if reservation != nil {
			if identity.ID == "" || identity.Backend != t.Backend || identity.Image != t.Image {
				return result, fmt.Errorf("invalid planned environment binding")
			}
			if err := reservation.BindEnvironment(taskCtx, identity); err != nil {
				return result, err
			}
		}
		if err := emit("environment.prepared", identity); err != nil {
			return result, err
		}
	} else if reservation != nil {
		return result, fmt.Errorf("%w: durable admission requires a planned environment", ErrUnsupported)
	}
	identityMismatch := false
	cleanupEnvironment := func(e ExecutionEnvironment) {
		cleanupCtx, cc := context.WithTimeout(context.Background(), 15*time.Second)
		defer cc()
		var destroyErr error
		if reservation != nil {
			destroyErr = fenced.DestroyFenced(cleanupCtx, e)
		} else {
			destroyErr = b.Destroy(cleanupCtx, e)
		}
		if err := destroyErr; err != nil {
			result.CleanupError = "environment destruction failed"
			result.Status = "cleanup_failed"
			runErr = errors.Join(runErr, err)
			if logErr := emit("environment.cleanup_failed", map[string]string{"environment_id": e.ID}); logErr != nil {
				runErr = errors.Join(runErr, logErr)
			}
		} else {
			admissionSafe = !identityMismatch
			if err := emit("environment.destroyed", e); err != nil {
				result.Status = "failed"
				runErr = errors.Join(runErr, err)
			}
		}
	}
	// Durable mode installs cleanup for the persisted identity before calling
	// Create, including a backend's empty/partial failure return.
	if reservation != nil {
		admissionSafe = false
		defer func() { cleanupEnvironment(identity) }()
	}
	e, err := b.Create(taskCtx, t)
	result.Environment = e
	if reservation != nil {
		result.Environment = identity
		if e != identity {
			identityMismatch = true
			result.CleanupError = "environment identity mismatch"
			result.Status = "cleanup_failed"
			err = errors.Join(err, fmt.Errorf("environment identity differs from durable binding"))
		} else if err == nil {
			err = reservation.ConfirmEnvironment(taskCtx)
		}
	} else if e.ID != "" {
		defer func() { cleanupEnvironment(e) }()
	}
	if err != nil {
		return result, err
	}
	if err = emit("environment.created", e); err != nil {
		return result, err
	}
	if err = b.Start(taskCtx, e); err != nil {
		return result, err
	}
	if err = emit("environment.started", e); err != nil {
		return result, err
	}
	names := make([]string, 0, len(t.Inputs))
	for n := range t.Inputs {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if err = b.Upload(taskCtx, e, n, t.Inputs[n]); err != nil {
			return result, err
		}
	}
	runCommand := func(kind string, c Command) (CommandResult, error) {
		target := e.ID
		if t.Backend == LoopbackHTTPBackendName {
			// Admit has already pinned this sole destination to trusted policy.
			// HTTP authorization must identify the destination, not just an env ID.
			target = t.Capabilities.Network.Allow[0]
		}
		if _, err := m.Authorize(ActionRequest{TenantID: t.TenantID, TaskID: t.TaskID, Kind: kind, Target: target, Command: c}); err != nil {
			return CommandResult{}, err
		}
		if err := emit("command.started", map[string]any{"kind": kind, "command": safeCommand(c)}); err != nil {
			return CommandResult{}, err
		}
		r, err := b.Execute(taskCtx, e, c, t.Limits.OutputBytes)
		r = safeResult(r)
		if logErr := emit("command.completed", r); logErr != nil {
			err = errors.Join(err, logErr)
		}
		return r, err
	}
	if err = emit("worker.started", map[string]string{"worker_id": t.WorkerID}); err != nil {
		return result, err
	}
	r, err := runCommand("execute", t.Command)
	result.Commands = append(result.Commands, r)
	if err != nil {
		return result, err
	}
	if r.ExitCode != 0 {
		return result, &CommandExitError{Code: r.ExitCode}
	}
	if err = emit("validation.started", nil); err != nil {
		return result, err
	}
	for _, v := range t.Validation {
		r, err := runCommand("validate", v.Command)
		vr := ValidationResult{Name: v.Name, CommandResult: r, Passed: err == nil && r.ExitCode == 0 && !r.Truncated}
		result.Validation = append(result.Validation, vr)
		if !vr.Passed {
			result.Evaluation = "validation_failed"
			logErr := emit("validation.failed", vr)
			return result, errors.Join(fmt.Errorf("validation %s failed", v.Name), err, logErr)
		}
	}
	remaining := t.Limits.ArtifactBytes
	for _, name := range t.ExpectedArtifacts {
		if remaining < 1 {
			return result, fmt.Errorf("artifact budget exhausted")
		}
		data, err := b.Download(taskCtx, e, name, remaining)
		if err != nil {
			return result, err
		}
		if len(data) > remaining {
			return result, fmt.Errorf("artifact exceeds budget")
		}
		remaining -= len(data)
		// First slice accepts text artifacts only. Reject instead of modifying a
		// patch or storing detected credentials under a misleading content hash.
		if !utf8.Valid(data) || safeText(string(data)) != string(data) {
			return result, fmt.Errorf("artifact rejected by content policy")
		}
		sum := sha256.Sum256(data)
		a := Artifact{Name: name, SHA256: hex.EncodeToString(sum[:]), Size: len(data), Data: data}
		result.Artifacts = append(result.Artifacts, a)
		if err := emit("artifact.created", a); err != nil {
			return result, err
		}
	}
	result.Evaluation = "checks_passed_review_required"
	result.Approval = "pending"
	result.Status = "awaiting_review"
	if err = emit("evaluation.completed", map[string]string{"evaluation": result.Evaluation, "approval": result.Approval}); err != nil {
		return result, err
	}
	return result, nil
}
