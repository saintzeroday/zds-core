package execution

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os/exec"
	"sync"
	"time"
)

// process is a trusted runtime invocation, not a worker-supplied host command.
type process struct {
	Args, Env []string
	Dir       string
	Input     []byte
	Limit     int
}
type runner interface {
	Run(context.Context, process) (CommandResult, error)
}
type processRunner struct{ binary string }

func (r processRunner) Run(ctx context.Context, p process) (CommandResult, error) {
	start := time.Now()
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	c := exec.CommandContext(runCtx, r.binary, p.Args...)
	c.Env = append([]string{}, p.Env...)
	c.Dir = p.Dir
	c.Stdin = bytes.NewReader(p.Input)
	c.WaitDelay = time.Second
	cap := &capture{remaining: p.Limit, cancel: cancel}
	c.Stdout = &streamCapture{cap: cap}
	c.Stderr = &streamCapture{cap: cap, stderr: true}
	err := c.Run()
	out := CommandResult{ExitCode: 0, Stdout: cap.out.String(), Stderr: cap.err.String(), Duration: time.Since(start), Truncated: cap.exceeded}
	if err != nil {
		out.ExitCode = -1
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			out.ExitCode = ee.ExitCode()
			err = nil
		}
	}
	if ctx.Err() != nil {
		return out, ctx.Err()
	}
	if cap.exceeded {
		return out, ErrOutputLimit
	}
	return out, err
}

type capture struct {
	mu        sync.Mutex
	out, err  bytes.Buffer
	remaining int
	exceeded  bool
	cancel    context.CancelFunc
}
type streamCapture struct {
	cap    *capture
	stderr bool
}

func (s *streamCapture) Write(p []byte) (int, error) {
	c := s.cap
	c.mu.Lock()
	defer c.mu.Unlock()
	n := len(p)
	keep := n
	if keep > c.remaining {
		keep = c.remaining
		c.exceeded = true
		c.cancel()
	}
	var w io.Writer = &c.out
	if s.stderr {
		w = &c.err
	}
	_, _ = w.Write(p[:keep])
	c.remaining -= keep
	return n, nil
}
