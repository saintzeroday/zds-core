package execution

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

// Explicit opt-in: never pull images, escalate privileges or probe networks from
// ordinary unit tests. The harness must pre-provision its private runtime home.
func TestPodmanLive(t *testing.T) {
	state := os.Getenv("ZDS_EXECUTION_TEST_RUNTIME")
	image := os.Getenv("ZDS_EXECUTION_TEST_IMAGE")
	if state == "" || image == "" {
		t.Skip("requires private rootless Podman runtime and preloaded immutable test image")
	}
	b, err := NewLocalContainerBackend(state)
	if err != nil {
		t.Fatal(err)
	}
	p, s := fixture(t)
	p.Images = []string{image}
	s.Image = image
	s.Limits.TimeoutSeconds = 20
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err = b.Check(ctx, s); err != nil {
		t.Fatal(err)
	}
	e, err := b.Create(ctx, s)
	if e.ID != "" {
		t.Cleanup(func() {
			ctx, c := context.WithTimeout(context.Background(), 15*time.Second)
			defer c()
			if err := b.Destroy(ctx, e); err != nil {
				t.Error(err)
			}
		})
	}
	if err != nil {
		t.Fatal(err)
	}
	if err = b.Start(ctx, e); err != nil {
		t.Fatal(err)
	}
	if status, err := b.Status(ctx, e); err != nil || status != "running" {
		t.Fatalf("status %s %v", status, err)
	}
	if err = b.Upload(ctx, e, "input.txt", []byte("isolated\n")); err != nil {
		t.Fatal(err)
	}
	// Tests only loopback, documentation-only TEST-NET and container-local
	// proc/cgroup files. No external scan or real credential is involved.
	checks := map[string]string{
		"uid and capabilities":           `test "$(id -u)" = 65534 && grep -Eq '^CapEff:[[:space:]]+0+$' /proc/self/status && grep -Eq '^NoNewPrivs:[[:space:]]+1$' /proc/self/status`,
		"root filesystem and host paths": `! touch /etc/zds-probe && test ! -e /home/operator && test ! -e /var/run/docker.sock && test ! -e /run/podman/podman.sock`,
		"empty credentials":              `test -z "$SSH_AUTH_SOCK$AWS_ACCESS_KEY_ID$OPENAI_API_KEY$GITHUB_TOKEN$HTTP_PROXY$HTTPS_PROXY" && test "$HOME" = /workspace`,
		"network isolation":              `test "$(ls /sys/class/net)" = lo && ! ip route | grep -q default && ! nc -z -w 1 192.0.2.1 80`,
		"memory and pid ceilings":        `test "$(cat /sys/fs/cgroup/memory.max)" = 536870912 && test "$(cat /sys/fs/cgroup/pids.max)" = 64 && test "$(cat /sys/fs/cgroup/memory.swap.max)" = 0`,
		"cpu ceiling":                    `set -- $(cat /sys/fs/cgroup/cpu.max); test "$1" = "$2"`,
		"disk ceiling":                   `df -k /workspace | tail -1 | awk '{ if ($2 > 131072) exit 1 }'`,
		"input and artifact":             `cp /workspace/input.txt /workspace/result.txt`,
	}
	for name, script := range checks {
		t.Run(name, func(t *testing.T) {
			r, err := b.Execute(ctx, e, Command{Argv: []string{"/bin/sh", "-c", script}}, 8192)
			if err != nil || r.ExitCode != 0 {
				t.Fatalf("exit %d, error %v, stdout %q stderr %q", r.ExitCode, err, r.Stdout, r.Stderr)
			}
		})
	}
	data, err := b.Download(ctx, e, "result.txt", 128)
	if err != nil || string(data) != "isolated\n" {
		t.Fatalf("artifact %q %v", data, err)
	}
	r, err := b.Execute(ctx, e, Command{Argv: []string{"/bin/sh", "-c", "exit 23"}}, 128)
	if err != nil || r.ExitCode != 23 {
		t.Fatalf("failed command %+v %v", r, err)
	}
	r, err = b.Execute(ctx, e, Command{Argv: []string{"/bin/sh", "-c", "while :; do printf 123456789; done"}}, 31)
	if !errors.Is(err, ErrOutputLimit) || len(r.Stdout)+len(r.Stderr) > 31 {
		t.Fatalf("output bound %+v %v", r, err)
	}
	if err = b.Stop(ctx, e); err != nil {
		t.Fatal(err)
	}
	if err = b.Destroy(ctx, e); err != nil {
		t.Fatal(err)
	}
	if _, err = b.Status(ctx, e); err == nil {
		t.Error("destroyed environment still exists")
	}
	// Full manager path proves output is collected and cleanup follows evaluation.
	s.Command = Command{Argv: []string{"/bin/sh", "-c", "printf verified > result.txt"}}
	m := managerFixture(t, p, &memoryRecorder{}, b)
	out, err := m.Run(ctx, s)
	if err != nil {
		t.Fatal(err)
	}
	if out.Status != "awaiting_review" || !strings.Contains(string(out.Artifacts[0].Data), "verified") {
		t.Fatalf("result %+v", out)
	}
	if _, err = b.Status(ctx, out.Environment); err == nil {
		t.Error("manager left environment behind")
	}
}
