package execution

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sync"
)

// LocalFixtureBackend uses the existing process runner for exactly one tool:
// sha256sum of supplied public fixture bytes in a new private temporary directory.
// It cannot execute caller commands or read caller-selected host paths. The host
// retains the backend; this is not an arbitrary-code sandbox or shell capability.
type LocalFixtureBackend struct {
	mu          sync.Mutex
	root, image string
	binary      string
	args        []string
	dirs        map[string]string
}

const LocalFixtureBackendName = "local-fixture-sha256"

func NewLocalFixtureBackend(disposableRoot string) (*LocalFixtureBackend, error) {
	binary, args := fixtureHashCommand()
	b, err := os.ReadFile(binary)
	if err != nil {
		return nil, fmt.Errorf("fixture hash tool unavailable")
	}
	sum := sha256.Sum256(b)
	return &LocalFixtureBackend{root: disposableRoot, image: "sha256:" + hex.EncodeToString(sum[:]), binary: binary, args: args, dirs: map[string]string{}}, nil
}

// Keep the executable allowlisted and hash-bound while selecting the native
// system utility available on each supported host OS.
func fixtureHashCommand() (string, []string) {
	if runtime.GOOS == "darwin" {
		return "/usr/bin/shasum", []string{"-a", "256", "--", "fixture.txt"}
	}
	return "/usr/bin/sha256sum", []string{"--", "fixture.txt"}
}

func (b *LocalFixtureBackend) Name() string  { return LocalFixtureBackendName }
func (b *LocalFixtureBackend) Image() string { return b.image }

// ValidateLocalFixtureTask rejects any extension of the fixed tool profile.
func ValidateLocalFixtureTask(t TaskSpec) error {
	command := Command{Argv: []string{"sha256sum", "fixture.txt"}}
	validation := []Validation{{Name: "fixture-readback", Command: command}}
	if t.Backend != LocalFixtureBackendName || !reflect.DeepEqual(t.Command, command) ||
		!reflect.DeepEqual(t.Validation, validation) || len(t.Inputs) != 1 ||
		!reflect.DeepEqual(t.ExpectedArtifacts, []string{"sha256.txt"}) ||
		!t.Capabilities.Shell || t.Capabilities.Network.Mode != "offline" || len(t.Capabilities.Network.Allow) != 0 ||
		len(t.Capabilities.Secrets) != 0 || t.Capabilities.Persistent {
		return fmt.Errorf("%w: outside fixed local fixture profile", ErrDenied)
	}
	data, ok := t.Inputs["fixture.txt"]
	if !ok || len(data) > 65536 || ValidateSourceFile("fixture.txt", string(data)) != nil {
		return fmt.Errorf("%w: invalid public fixture", ErrDenied)
	}
	return nil
}

func (b *LocalFixtureBackend) Check(ctx context.Context, t TaskSpec) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := ValidateLocalFixtureTask(t); err != nil {
		return err
	}
	data, err := os.ReadFile(b.binary)
	if err != nil {
		return fmt.Errorf("fixture hash tool unavailable")
	}
	sum := sha256.Sum256(data)
	if t.Image != b.image || b.image != "sha256:"+hex.EncodeToString(sum[:]) {
		return ErrDenied
	}
	return nil
}
func (b *LocalFixtureBackend) Create(ctx context.Context, t TaskSpec) (ExecutionEnvironment, error) {
	if err := b.Check(ctx, t); err != nil {
		return ExecutionEnvironment{}, err
	}
	dir, err := os.MkdirTemp(b.root, "zds-fixture-")
	if err != nil {
		return ExecutionEnvironment{}, err
	}
	e := ExecutionEnvironment{ID: filepath.Base(dir), Backend: b.Name(), Image: b.image}
	b.mu.Lock()
	b.dirs[e.ID] = dir
	b.mu.Unlock()
	return e, nil
}
func (b *LocalFixtureBackend) directory(e ExecutionEnvironment) (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	dir := b.dirs[e.ID]
	if dir == "" || e.Backend != b.Name() || e.Image != b.image {
		return "", ErrDenied
	}
	return dir, nil
}
func (b *LocalFixtureBackend) Start(ctx context.Context, e ExecutionEnvironment) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	_, err := b.directory(e)
	return err
}
func (b *LocalFixtureBackend) Upload(ctx context.Context, e ExecutionEnvironment, name string, data []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	dir, err := b.directory(e)
	if err != nil {
		return err
	}
	if name != "fixture.txt" || len(data) > 65536 || ValidateSourceFile(name, string(data)) != nil {
		return ErrDenied
	}
	f, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	return closeErr
}
func (b *LocalFixtureBackend) Execute(ctx context.Context, e ExecutionEnvironment, c Command, limit int) (CommandResult, error) {
	dir, err := b.directory(e)
	if err != nil {
		return CommandResult{}, err
	}
	if !reflect.DeepEqual(c.Argv, []string{"sha256sum", "fixture.txt"}) || limit < 1 || limit > 1<<20 {
		return CommandResult{}, ErrDenied
	}
	r, err := (processRunner{binary: b.binary}).Run(ctx, process{Args: b.args, Env: []string{"LC_ALL=C"}, Dir: dir, Limit: limit})
	if err == nil && r.ExitCode == 0 && !r.Truncated {
		err = os.WriteFile(filepath.Join(dir, "sha256.txt"), []byte(r.Stdout), 0600)
	}
	return r, err
}
func (b *LocalFixtureBackend) Download(ctx context.Context, e ExecutionEnvironment, name string, limit int) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	dir, err := b.directory(e)
	if err != nil {
		return nil, err
	}
	if name != "sha256.txt" {
		return nil, ErrDenied
	}
	data, err := os.ReadFile(filepath.Join(dir, name))
	if len(data) > limit {
		return nil, ErrOutputLimit
	}
	return data, err
}
func (b *LocalFixtureBackend) Stop(ctx context.Context, e ExecutionEnvironment) error {
	// Commands are synchronous and owned by their caller's context. There is no
	// separate service to stop or resumable worker process behind this backend.
	return ErrUnsupported
}
func (b *LocalFixtureBackend) Destroy(_ context.Context, e ExecutionEnvironment) error {
	dir, err := b.directory(e)
	if err != nil {
		return err
	}
	if err = os.RemoveAll(dir); err != nil {
		return err
	}
	b.mu.Lock()
	delete(b.dirs, e.ID)
	b.mu.Unlock()
	return nil
}
func (b *LocalFixtureBackend) Status(ctx context.Context, e ExecutionEnvironment) (string, error) {
	if err := b.Start(ctx, e); err != nil {
		return "", err
	}
	return "ready", nil
}
