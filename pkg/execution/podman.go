package execution

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

// LocalContainerBackend uses a dedicated rootless Podman storage/runtime home.
// Images must be preloaded by the operator. Task execution never pulls images.
// StateDir must be private, outside canonical repositories and provisioned for
// this service account. No operator environment or credential files are read.
type LocalContainerBackend struct {
	run   runner
	state string
}

func NewLocalContainerBackend(stateDir string) (*LocalContainerBackend, error) {
	if runtime.GOOS != "linux" {
		return nil, fmt.Errorf("%w: rootless podman requires linux", ErrUnsupported)
	}
	if !filepath.IsAbs(stateDir) {
		return nil, fmt.Errorf("runtime state directory must be absolute")
	}
	fi, err := os.Lstat(stateDir)
	if err != nil || !fi.IsDir() || fi.Mode().Perm()&0077 != 0 {
		return nil, fmt.Errorf("runtime state directory must exist and be private (0700)")
	}
	binary, err := exec.LookPath("podman")
	if err != nil {
		return nil, err
	}
	// Explicit empty configuration prevents host-configured automatic mounts,
	// devices and environment defaults from widening worker authority.
	configDir := filepath.Join(stateDir, ".config", "containers")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		return nil, err
	}
	for _, name := range []string{"containers.conf", "mounts.conf"} {
		p := filepath.Join(configDir, name)
		f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err == nil {
			if err = f.Close(); err != nil {
				return nil, err
			}
			continue
		}
		// Never overwrite competing configuration or read credential stores.
		fi, statErr := os.Lstat(p)
		if statErr != nil || !fi.Mode().IsRegular() || fi.Size() != 0 {
			return nil, fmt.Errorf("execution runtime config must be an empty regular file")
		}
	}
	return &LocalContainerBackend{run: processRunner{binary: binary}, state: stateDir}, nil
}
func (b *LocalContainerBackend) Name() string { return "local-container" }
func (b *LocalContainerBackend) invocation(args []string, input []byte, limit int) process {
	return process{Args: append([]string{"--remote=false", "--root", filepath.Join(b.state, "storage"), "--runroot", filepath.Join(b.state, "run"), "--storage-driver=vfs", "--cgroup-manager=cgroupfs"}, args...),
		Env: []string{"PATH=/usr/bin:/bin", "HOME=" + b.state, "XDG_CONFIG_HOME=" + filepath.Join(b.state, ".config"), "CONTAINERS_CONF=" + filepath.Join(b.state, ".config", "containers", "containers.conf"), "XDG_RUNTIME_DIR=" + b.state, "LANG=C"}, Dir: b.state, Input: input, Limit: limit}
}
func (b *LocalContainerBackend) call(ctx context.Context, args []string, input []byte, limit int) (CommandResult, error) {
	return b.run.Run(ctx, b.invocation(args, input, limit))
}
func (b *LocalContainerBackend) control(ctx context.Context, args ...string) error {
	r, err := b.call(ctx, args, nil, 8192)
	if err != nil {
		return err
	}
	if r.ExitCode != 0 {
		return fmt.Errorf("podman operation failed (exit %d): %s", r.ExitCode, safeText(r.Stderr))
	}
	return nil
}
func (b *LocalContainerBackend) Check(ctx context.Context, t TaskSpec) error {
	if t.Capabilities.Network.Mode != "offline" || len(t.Capabilities.Network.Allow) > 0 || len(t.Capabilities.Secrets) > 0 || t.Capabilities.Persistent || !imageID.MatchString(t.Image) {
		return ErrUnsupported
	}
	if err := validateLimits(t.Limits); err != nil {
		return err
	}
	r, err := b.call(ctx, []string{"info", "--format", "{{.Host.Security.Rootless}} {{.Host.CgroupsVersion}}"}, nil, 8192)
	if err != nil {
		return err
	}
	if r.ExitCode != 0 || strings.TrimSpace(r.Stdout) != "true v2" {
		return fmt.Errorf("rootless podman with cgroup v2 is required")
	}
	return b.control(ctx, "image", "exists", t.Image)
}
func (b *LocalContainerBackend) Create(ctx context.Context, t TaskSpec) (ExecutionEnvironment, error) {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return ExecutionEnvironment{}, err
	}
	e := ExecutionEnvironment{ID: "zds-" + hex.EncodeToString(nonce[:]), Backend: b.Name(), Image: t.Image}
	return e, b.create(ctx, t, e, nil)
}
func (b *LocalContainerBackend) create(ctx context.Context, t TaskSpec, e ExecutionEnvironment, extra []string) error {
	return b.createWithLifetime(ctx, t, e, extra, t.Limits.TimeoutSeconds+30)
}
func (b *LocalContainerBackend) createWithLifetime(ctx context.Context, t TaskSpec, e ExecutionEnvironment, extra []string, sleepSeconds int) error {
	l := t.Limits
	args := []string{"create", "--name", e.ID, "--pull=never", "--network=none", "--no-hosts", "--read-only", "--read-only-tmpfs=false",
		"--cap-drop=ALL", "--security-opt=no-new-privileges", "--user=65534:65534", "--pid=private", "--ipc=private", "--uts=private", "--image-volume=ignore",
		"--http-proxy=false", "--unsetenv-all", "--env=PATH=/usr/bin:/bin", "--env=HOME=/workspace", "--env=LANG=C",
		"--cpus=" + strconv.Itoa(l.CPUs), "--memory=" + strconv.Itoa(l.MemoryMiB) + "m", "--memory-swap=" + strconv.Itoa(l.MemoryMiB) + "m", "--pids-limit=" + strconv.Itoa(l.PIDs),
		"--ulimit=nofile=256:256", "--ulimit=core=0:0", "--log-driver=none",
		"--tmpfs=/workspace:rw,nosuid,nodev,size=" + strconv.Itoa(l.WorkspaceMiB) + "m,mode=1777",
		"--tmpfs=/tmp:rw,nosuid,nodev,noexec,size=16m,mode=1777",
		"--workdir=/workspace", "--entrypoint=/bin/sleep"}
	args = append(args, extra...)
	args = append(args, t.Image, strconv.Itoa(sleepSeconds))
	return b.control(ctx, args...)
}
func validEnvironment(e ExecutionEnvironment) bool {
	return strings.HasPrefix(e.ID, "zds-") && len(e.ID) == 36 && validID(e.ID)
}
func (b *LocalContainerBackend) Start(ctx context.Context, e ExecutionEnvironment) error {
	if !validEnvironment(e) {
		return ErrDenied
	}
	return b.control(ctx, "start", e.ID)
}
func (b *LocalContainerBackend) Execute(ctx context.Context, e ExecutionEnvironment, c Command, limit int) (CommandResult, error) {
	if !validEnvironment(e) || !validCommand(c) || limit < 1 || limit > 8<<20 {
		return CommandResult{}, ErrDenied
	}
	args := append([]string{"exec", "--user=65534:65534", "--workdir=/workspace", e.ID}, c.Argv...)
	return b.call(ctx, args, nil, limit)
}
func (b *LocalContainerBackend) Upload(ctx context.Context, e ExecutionEnvironment, name string, data []byte) error {
	if !validEnvironment(e) || !validPath(name) || len(data) > 8<<20 {
		return ErrDenied
	}
	// The script is constant; the destination is a positional argument. All
	// writes happen inside the guest, never by following a host-side symlink.
	r, err := b.call(ctx, []string{"exec", "-i", "--user=65534:65534", "--workdir=/workspace", e.ID, "/bin/sh", "-c", `mkdir -p -- "$(dirname -- "$1")" && cat > "$1"`, "upload", "/workspace/" + name}, data, 8192)
	if err != nil {
		return err
	}
	if r.ExitCode != 0 {
		return fmt.Errorf("upload failed")
	}
	return nil
}
func (b *LocalContainerBackend) Download(ctx context.Context, e ExecutionEnvironment, name string, limit int) ([]byte, error) {
	if !validPath(name) {
		return nil, ErrDenied
	}
	r, err := b.Execute(ctx, e, Command{Argv: []string{"/bin/cat", "/workspace/" + name}}, limit)
	if err != nil {
		return nil, err
	}
	if r.ExitCode != 0 {
		return nil, fmt.Errorf("artifact read failed")
	}
	return []byte(r.Stdout), nil
}
func (b *LocalContainerBackend) Stop(ctx context.Context, e ExecutionEnvironment) error {
	if !validEnvironment(e) {
		return ErrDenied
	}
	return b.control(ctx, "stop", "--time=0", e.ID)
}
func (b *LocalContainerBackend) Destroy(ctx context.Context, e ExecutionEnvironment) error {
	if !validEnvironment(e) {
		return ErrDenied
	}
	return b.control(ctx, "rm", "--force", "--ignore", e.ID)
}
func (b *LocalContainerBackend) Status(ctx context.Context, e ExecutionEnvironment) (string, error) {
	if !validEnvironment(e) {
		return "", ErrDenied
	}
	r, err := b.call(ctx, []string{"inspect", "--format", "{{.State.Status}}", e.ID}, nil, 8192)
	if err != nil {
		return "", err
	}
	if r.ExitCode != 0 {
		return "", fmt.Errorf("environment status unavailable")
	}
	return strings.TrimSpace(r.Stdout), nil
}
