package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"

	"github.com/saintzeroday/zds-core/pkg/execution"
	"github.com/spf13/cobra"
)

type protocolBackendFactory func(string, execution.PreparedReceipt) (execution.Backend, error)

// Construction remains below Guardian and resource admission. Even runtime
// configuration creation is excluded from denied/capacity-refused attempts.
type protocolLazyBackend struct {
	factory    protocolBackendFactory
	runtimeDir string
	prepared   execution.PreparedReceipt
	backend    execution.Backend
}

func (b *protocolLazyBackend) Name() string { return "local-container" }
func (b *protocolLazyBackend) Check(ctx context.Context, t execution.TaskSpec) error {
	var err error
	b.backend, err = b.factory(b.runtimeDir, b.prepared)
	if err != nil {
		return err
	}
	if b.backend == nil || b.backend.Name() != b.Name() {
		return fmt.Errorf("%w: bound backend required", execution.ErrUnsupported)
	}
	if _, ok := b.backend.(execution.PlannedEnvironmentBackend); !ok {
		return fmt.Errorf("%w: prepared environment backend required", execution.ErrUnsupported)
	}
	return b.backend.Check(ctx, t)
}
func (b *protocolLazyBackend) PlannedEnvironment(t execution.TaskSpec) (execution.ExecutionEnvironment, error) {
	return b.backend.(execution.PlannedEnvironmentBackend).PlannedEnvironment(t)
}
func (b *protocolLazyBackend) Create(ctx context.Context, t execution.TaskSpec) (execution.ExecutionEnvironment, error) {
	return b.backend.Create(ctx, t)
}
func (b *protocolLazyBackend) Start(ctx context.Context, e execution.ExecutionEnvironment) error {
	return b.backend.Start(ctx, e)
}
func (b *protocolLazyBackend) Execute(ctx context.Context, e execution.ExecutionEnvironment, c execution.Command, l int) (execution.CommandResult, error) {
	return b.backend.Execute(ctx, e, c, l)
}
func (b *protocolLazyBackend) Upload(ctx context.Context, e execution.ExecutionEnvironment, n string, v []byte) error {
	return b.backend.Upload(ctx, e, n, v)
}
func (b *protocolLazyBackend) Download(ctx context.Context, e execution.ExecutionEnvironment, n string, l int) ([]byte, error) {
	return b.backend.Download(ctx, e, n, l)
}
func (b *protocolLazyBackend) Stop(ctx context.Context, e execution.ExecutionEnvironment) error {
	return b.backend.Stop(ctx, e)
}
func (b *protocolLazyBackend) Destroy(ctx context.Context, e execution.ExecutionEnvironment) error {
	return b.backend.Destroy(ctx, e)
}
func (b *protocolLazyBackend) Status(ctx context.Context, e execution.ExecutionEnvironment) (string, error) {
	return b.backend.Status(ctx, e)
}

func defaultProtocolBackend(runtimeDir string, p execution.PreparedReceipt) (execution.Backend, error) {
	b, err := execution.NewLocalContainerBackend(runtimeDir)
	if err != nil {
		return nil, err
	}
	return execution.NewAttemptContainerBackend(b, p)
}

type executionV1Options struct{ TaskPath, PolicyPath, RuntimeDir, CapacityPath, AttemptID, EvidenceRoot string }

func newExecutionCapabilitiesCommand() *cobra.Command {
	return &cobra.Command{Use: "capabilities", Args: cobra.NoArgs, Short: "Describe compiled execution protocol without accessing state or runtime", SilenceErrors: true, SilenceUsage: true,
		PersistentPreRunE: func(*cobra.Command, []string) error { return nil }, RunE: func(c *cobra.Command, _ []string) error {
			return json.NewEncoder(c.OutOrStdout()).Encode(map[string]any{"protocol": execution.ProtocolName, "versions": []int{1}, "platform": runtime.GOOS, "compiled_backend": "local-container", "runtime_verified": false, "requires": []string{"linux", "rootless-podman-cgroup-v2", "preloaded-immutable-image", "create-timeout", "private-owned-evidence-root"}, "receipt_max_bytes": execution.ProtocolReceiptMaxBytes, "task_max_bytes": 12 << 20, "policy_max_bytes": 65536, "capacity_max_bytes": 16384, "cleanup_timeout_seconds": 15, "signal_cancellation": true, "global_idempotency": false})
		}}
}
func readExecutionProtocolJSON(path string, max int64, value any) (string, error) {
	f, err := openExecutionProtocolInput(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > max {
		return "", fmt.Errorf("protocol input must be a bounded regular file")
	}
	raw, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return "", err
	}
	if int64(len(raw)) > max {
		return "", fmt.Errorf("protocol input exceeds byte limit")
	}
	if err = execution.DecodeProtocolJSON(raw, value); err != nil {
		return "", err
	}
	return execution.BytesSHA256(raw), nil
}

type executionProtocolRecorder struct {
	journal                                   *execution.Journal
	bytes                                     int
	failed                                    error
	possible, destroyed, evaluated, completed bool
}

func (r *executionProtocolRecorder) Record(event execution.Event) error {
	b, err := json.Marshal(event)
	if err == nil && r.bytes+len(b)+1 > 64<<20 {
		err = fmt.Errorf("execution journal byte budget exceeded")
	}
	if err == nil {
		err = r.journal.Record(event)
	}
	if err != nil {
		r.failed = errors.Join(r.failed, err)
		return err
	}
	r.bytes += len(b) + 1
	switch event.Type {
	case "environment.prepared":
		r.possible = true
	case "environment.destroyed":
		r.destroyed = true
	case "evaluation.completed":
		r.evaluated = true
	case "task.completed":
		r.completed = true
	}
	return nil
}
func protocolErrorCode(err error, result execution.ExecutionResult, evidenceFailed bool) string {
	if evidenceFailed {
		return "evidence_failed"
	}
	if result.CleanupError != "" {
		return "cleanup_failed"
	}
	if err == nil {
		return ""
	}
	switch {
	case errors.Is(err, execution.ErrDenied):
		return "denied"
	case errors.Is(err, execution.ErrUnsupported):
		return "unsupported"
	case errors.Is(err, execution.ErrCapacity):
		return "capacity_unavailable"
	case errors.Is(err, execution.ErrOutputLimit):
		return "output_limit"
	case errors.Is(err, context.Canceled):
		return "cancelled"
	case errors.Is(err, context.DeadlineExceeded):
		return "timed_out"
	}
	var exit *execution.CommandExitError
	if errors.As(err, &exit) {
		return "candidate_failed"
	}
	if result.Evaluation == "validation_failed" {
		return "validation_failed"
	}
	return "failed"
}
func runExecutionV1(c *cobra.Command, o executionV1Options, factory protocolBackendFactory) (returnErr error) {
	var p execution.Policy
	var task execution.TaskSpec
	policySHA, err := readExecutionProtocolJSON(o.PolicyPath, 65536, &p)
	if err != nil {
		return err
	}
	taskSHA, err := readExecutionProtocolJSON(o.TaskPath, 12<<20, &task)
	if err != nil {
		return err
	}
	g, err := execution.NewGuardian(p)
	if err != nil {
		return err
	}
	var pool *execution.ResourcePool
	capacitySHA := ""
	if o.CapacityPath != "" {
		var capacity execution.Capacity
		capacitySHA, err = readExecutionProtocolJSON(o.CapacityPath, 16384, &capacity)
		if err != nil {
			return err
		}
		pool, err = execution.NewResourcePool(capacity)
		if err != nil {
			return err
		}
	}
	if err = c.Context().Err(); err != nil {
		return err
	}
	binary, err := os.Executable()
	if err != nil {
		return err
	}
	// Linux clients may execute an already verified FD. /proc/self/exe pins the
	// running inode even if its original pathname was replaced or unlinked.
	if runtime.GOOS == "linux" {
		binary = "/proc/self/exe"
	}
	binarySHA, err := execution.FileSHA256(binary, 1<<30)
	if err != nil {
		return err
	}
	store, err := execution.PrepareAttempt(o.EvidenceRoot, o.AttemptID, task, taskSHA, policySHA, capacitySHA, binarySHA)
	if err != nil {
		return err
	}
	defer store.Close()
	prepared := store.Prepared
	terminal := execution.TerminalReceipt{PreparedReceipt: prepared, PreparedSHA256: store.PreparedSHA256, Status: "failed", Evaluation: "not_run", Approval: "not_requested", Artifacts: []execution.ReceiptArtifact{}}
	terminal.Phase = "terminal"
	terminal.EvidenceStatus = "complete"
	result := execution.ExecutionResult{TaskID: p.TaskID, TenantID: p.TenantID, Status: "failed", Evaluation: "not_run", Approval: "not_requested"}
	var rec *executionProtocolRecorder
	var runErr error
	journal, err := execution.NewJournal(prepared.Evidence.EventsFile)
	if err == nil {
		err = store.Sync()
	}
	if err != nil {
		if journal != nil {
			journal.Close()
		}
		runErr = err
		terminal.EvidenceStatus = "incomplete"
	} else {
		rec = &executionProtocolRecorder{journal: journal}
		var backends []execution.Backend
		if p.Backend == "local-container" {
			backends = append(backends, &protocolLazyBackend{factory: factory, runtimeDir: o.RuntimeDir, prepared: prepared})
		}
		if runErr == nil {
			var manager *execution.Manager
			manager, runErr = execution.NewManager(g, rec, backends...)
			if runErr == nil {
				result, runErr = manager.RunWithResources(c.Context(), task, pool)
			}
		}
		if closeErr := journal.Close(); closeErr != nil {
			rec.failed = errors.Join(rec.failed, closeErr)
			runErr = errors.Join(runErr, closeErr)
		}
	}
	if rec != nil {
		if rec.possible {
			terminal.EffectsStatus = "possible"
			terminal.CleanupStatus = "unknown"
		}
		if rec.destroyed {
			terminal.CleanupStatus = "verified_destroyed"
		}
		if result.CleanupError != "" {
			terminal.CleanupStatus = "failed"
		}
		if rec.evaluated && rec.completed && runErr == nil {
			terminal.EffectsStatus = "completed"
		}
		if rec.failed != nil {
			terminal.EvidenceStatus = "incomplete"
		}
	}
	terminal.Status = result.Status
	terminal.Evaluation = result.Evaluation
	terminal.Approval = result.Approval
	for i, a := range result.Artifacts {
		name := fmt.Sprintf("artifact-%02d.txt", i)
		if err = store.Write(name, a.Data); err != nil {
			terminal.EvidenceStatus = "incomplete"
			runErr = errors.Join(runErr, err)
			break
		}
		terminal.Artifacts = append(terminal.Artifacts, execution.ReceiptArtifact{Name: a.Name, Path: filepath.Join(prepared.Evidence.AttemptDir, name), SHA256: a.SHA256, Size: a.Size})
	}
	resultBytes, err := json.MarshalIndent(result, "", "  ")
	if err == nil {
		err = store.Write("result.json", append(resultBytes, '\n'))
	}
	if err != nil {
		terminal.EvidenceStatus = "incomplete"
		runErr = errors.Join(runErr, err)
	} else {
		terminal.ResultSHA256 = execution.BytesSHA256(append(resultBytes, '\n'))
	}
	terminal.EventsSHA256, err = execution.FileSHA256(prepared.Evidence.EventsFile, 64<<20)
	if err != nil {
		terminal.EvidenceStatus = "incomplete"
		runErr = errors.Join(runErr, err)
	}
	terminal.ErrorCode = protocolErrorCode(runErr, result, terminal.EvidenceStatus == "incomplete")
	raw, err := store.WriteTerminal(terminal)
	if err != nil {
		return errors.Join(runErr, err)
	}
	n, err := c.OutOrStdout().Write(raw)
	if err == nil && n != len(raw) {
		err = io.ErrShortWrite
	}
	return errors.Join(runErr, err)
}
