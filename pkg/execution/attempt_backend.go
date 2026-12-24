package execution

import (
	"context"
	"fmt"
	"strconv"
	"strings"
)

// AttemptContainerBackend adds v1 ownership and independent runtime lifetime.
// It never adopts an existing environment and does not grant extra authority.
type AttemptContainerBackend struct {
	*LocalContainerBackend
	identity             ExecutionEnvironment
	attemptID, ownership string
	taskID               string
	tenantID             int64
	requestDigest        string
	maxSeconds           int
}

func NewAttemptContainerBackend(b *LocalContainerBackend, p PreparedReceipt) (*AttemptContainerBackend, error) {
	if b == nil || p.Protocol != ProtocolName || p.Version != 1 || p.Phase != "prepared" || p.Environment.Backend != "local-container" || !imageID.MatchString(p.Environment.Image) || !validID(p.AttemptID) || !validEnvironment(p.Environment) || !hexDigest(p.OwnershipDigest) || !hexDigest(p.RequestDigest) || p.Environment.ID != "zds-"+p.OwnershipDigest[:32] || p.MaxRuntimeSeconds < 31 || p.MaxRuntimeSeconds > 1830 {
		return nil, fmt.Errorf("invalid prepared container binding")
	}
	return &AttemptContainerBackend{LocalContainerBackend: b, identity: p.Environment, attemptID: p.AttemptID, ownership: p.OwnershipDigest, taskID: p.Binding.TaskID, tenantID: p.Binding.TenantID, requestDigest: p.RequestDigest, maxSeconds: p.MaxRuntimeSeconds}, nil
}
func (b *AttemptContainerBackend) PlannedEnvironment(t TaskSpec) (ExecutionEnvironment, error) {
	if t.Image != b.identity.Image || t.Backend != b.identity.Backend || TaskDigest(t) != b.requestDigest {
		return ExecutionEnvironment{}, ErrDenied
	}
	return b.identity, nil
}
func hasHelpFlag(help, flag string) bool {
	for _, word := range strings.Fields(help) {
		if word == flag {
			return true
		}
	}
	return false
}
func (b *AttemptContainerBackend) Check(ctx context.Context, t TaskSpec) error {
	if _, err := b.PlannedEnvironment(t); err != nil {
		return err
	}
	if err := b.LocalContainerBackend.Check(ctx, t); err != nil {
		return err
	}
	r, err := b.call(ctx, []string{"create", "--help"}, nil, 65536)
	if err != nil || r.ExitCode != 0 || !hasHelpFlag(r.Stdout, "--timeout") || !hasHelpFlag(r.Stdout, "--label") || !hasHelpFlag(r.Stdout, "--stop-timeout") {
		return fmt.Errorf("%w: finite container lifetime unavailable", ErrUnsupported)
	}
	r, err = b.call(ctx, []string{"container", "exists", b.identity.ID}, nil, 8192)
	if err != nil {
		return err
	}
	if r.ExitCode == 0 {
		return fmt.Errorf("%w: prepared environment already exists", ErrDenied)
	}
	if r.ExitCode != 1 {
		return fmt.Errorf("environment absence could not be verified")
	}
	return nil
}
func (b *AttemptContainerBackend) Create(ctx context.Context, t TaskSpec) (ExecutionEnvironment, error) {
	if _, err := b.PlannedEnvironment(t); err != nil {
		return ExecutionEnvironment{}, err
	}
	extra := []string{"--timeout=" + strconv.Itoa(b.maxSeconds), "--stop-timeout=0", "--label=io.zds.attempt=" + b.attemptID, "--label=io.zds.ownership=" + b.ownership, "--label=io.zds.task=" + b.taskID, "--label=io.zds.tenant=" + strconv.FormatInt(b.tenantID, 10)}
	// PID1 outlives the conmon ceiling so a natural sleep exit cannot mask a
	// missing runtime timeout in independent crash qualification.
	return b.identity, b.createWithLifetime(ctx, t, b.identity, extra, b.maxSeconds+30)
}
func (b *AttemptContainerBackend) owned(ctx context.Context, e ExecutionEnvironment) (bool, error) {
	if e != b.identity {
		return false, ErrDenied
	}
	r, err := b.call(ctx, []string{"container", "exists", e.ID}, nil, 8192)
	if err != nil {
		return false, err
	}
	if r.ExitCode == 1 {
		return false, nil
	}
	if r.ExitCode != 0 {
		return false, fmt.Errorf("environment ownership unavailable")
	}
	r, err = b.call(ctx, []string{"inspect", "--format", `{{ index .Config.Labels "io.zds.ownership" }} {{.Image}}`, e.ID}, nil, 8192)
	if err != nil {
		return false, err
	}
	fields := strings.Fields(r.Stdout)
	if r.ExitCode != 0 || len(fields) != 2 || fields[0] != b.ownership || strings.TrimPrefix(fields[1], "sha256:") != strings.TrimPrefix(e.Image, "sha256:") {
		return false, fmt.Errorf("%w: environment ownership mismatch", ErrDenied)
	}
	return true, nil
}
func (b *AttemptContainerBackend) Start(ctx context.Context, e ExecutionEnvironment) error {
	ok, err := b.owned(ctx, e)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("prepared environment is absent")
	}
	return b.LocalContainerBackend.Start(ctx, e)
}
func (b *AttemptContainerBackend) Destroy(ctx context.Context, e ExecutionEnvironment) error {
	ok, err := b.owned(ctx, e)
	if err != nil {
		return err
	}
	if !ok {
		return nil
	}
	return b.LocalContainerBackend.Destroy(ctx, e)
}
