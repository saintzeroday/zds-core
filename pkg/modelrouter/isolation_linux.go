//go:build linux

package modelrouter

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

const isolationBwrap = "/usr/bin/bwrap"
const isolationPrlimit = "/usr/bin/prlimit"

func newIsolatedProcessPlatform(config IsolatedProcessConfig) (*IsolatedProcessProvider, error) {
	for _, tool := range []string{isolationBwrap, isolationPrlimit} {
		info, err := os.Stat(tool)
		if err != nil || !info.Mode().IsRegular() || info.Mode()&0111 == 0 {
			return nil, ErrIsolatedRuntime
		}
	}
	openFile := func(path string, executable bool) (*os.File, error) {
		if !filepath.IsAbs(path) {
			return nil, fmt.Errorf("isolated runtime paths must be absolute")
		}
		file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
		if err != nil {
			return nil, ErrIsolatedRuntime
		}
		info, err := file.Stat()
		if err != nil || !info.Mode().IsRegular() || (executable && info.Mode()&0111 == 0) {
			file.Close()
			return nil, ErrIsolatedRuntime
		}
		if executable {
			var header [4]byte
			n, err := file.ReadAt(header[:], 0)
			if err != nil || n != 4 || string(header[:]) != "\x7fELF" {
				file.Close()
				return nil, fmt.Errorf("isolated runtime requires an ELF executable")
			}
		}
		return file, nil
	}
	executable, err := openFile(config.Executable, true)
	if err != nil {
		return nil, err
	}
	model, err := openFile(config.ModelFile, false)
	if err != nil {
		executable.Close()
		return nil, err
	}
	return &IsolatedProcessProvider{config: config, executable: executable, model: model, slot: make(chan struct{}, 1)}, nil
}

func isolatedProcessArgs(config IsolatedProcessConfig) []string {
	cpu := strconv.Itoa(config.CPUSeconds)
	memory := strconv.FormatUint(config.AddressSpaceBytes, 10)
	args := []string{"--cpu=" + cpu + ":" + cpu, "--as=" + memory + ":" + memory, "--core=0:0", "--nofile=64:64", "--fsize=67108864:67108864", "--", isolationBwrap,
		"--unshare-all", "--unshare-user", "--unshare-net", "--unshare-pid", "--disable-userns", "--new-session", "--die-with-parent", "--cap-drop", "ALL", "--clearenv",
		"--proc", "/proc", "--dev", "/dev", "--size", "67108864", "--tmpfs", "/tmp", "--dir", "/home", "--dir", "/run",
		"--ro-bind-fd", "3", "/app/runtime", "--ro-bind-fd", "4", "/model/weights",
		"--ro-bind", isolationPrlimit, "/app/prlimit"}
	// Libraries support a CPU ELF runtime; no /usr/bin, host home, host root,
	// resolver, credential files, GPU devices or host Unix sockets are mounted.
	for _, library := range []string{"/lib", "/lib64", "/usr/lib", "/usr/lib64"} {
		if info, err := os.Stat(library); err == nil && info.IsDir() {
			args = append(args, "--ro-bind", library, library)
		}
	}
	for _, pair := range [][2]string{{"PATH", "/app"}, {"TMPDIR", "/tmp"}, {"LANG", "C.UTF-8"}, {"GOMAXPROCS", "2"}, {"OMP_NUM_THREADS", "2"}, {"OPENBLAS_NUM_THREADS", "2"}, {"MKL_NUM_THREADS", "2"}} {
		args = append(args, "--setenv", pair[0], pair[1])
	}
	// Apply the same hard process ceiling after the new user/PID namespaces
	// exist. Applying it to the trusted outer launcher counts desktop threads
	// and can prevent bubblewrap from creating its namespace at all. No candidate
	// instruction runs before this fixed, read-only limiter execs the runtime.
	args = append(args, "--chdir", "/tmp", "--remount-ro", "/", "--", "/app/prlimit", "--nproc=128:128", "--", "/app/runtime")
	return append(args, config.Args...)
}

type isolatedOutput struct {
	data     bytes.Buffer
	limit    int
	overflow bool
	cancel   context.CancelFunc
	discard  bool
}

func (w *isolatedOutput) Write(p []byte) (int, error) {
	if len(p) > w.limit {
		w.overflow = true
		w.cancel()
		return 0, ErrIsolatedRuntime
	}
	w.limit -= len(p)
	if !w.discard {
		_, _ = w.data.Write(p)
	}
	return len(p), nil
}

func runIsolatedProcess(ctx context.Context, cancel context.CancelFunc, p *IsolatedProcessProvider, input []byte) ([]byte, error) {
	cmd := exec.CommandContext(ctx, isolationPrlimit, isolatedProcessArgs(p.config)...)
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	cmd.ExtraFiles = []*os.File{p.executable, p.model}
	cmd.Stdin = bytes.NewReader(input)
	stdout := &isolatedOutput{limit: isolatedIPCBytes, cancel: cancel}
	stderr := &isolatedOutput{limit: 16 << 10, cancel: cancel, discard: true}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	cmd.WaitDelay = time.Second
	err := cmd.Run()
	if stdout.overflow || stderr.overflow {
		return nil, fmt.Errorf("isolated runtime output exceeded budget")
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return nil, fmt.Errorf("%w (exit %d)", ErrIsolatedRuntime, exit.ExitCode())
		}
		return nil, ErrIsolatedRuntime
	}
	return stdout.data.Bytes(), nil
}
