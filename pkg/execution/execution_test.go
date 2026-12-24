package execution

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

const testImage = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func fixture(t *testing.T) (Policy, TaskSpec) {
	t.Helper()
	l := DefaultLimits()
	v := []Validation{{Name: "expected-output", Command: Command{Argv: []string{"/bin/sh", "-c", "test -f /workspace/result.txt"}}}}
	p := Policy{Version: "v1", TenantID: 7, TaskID: "test-task", Backend: "local-container", Images: []string{testImage}, Max: l, Shell: true, Validation: v}
	s := TaskSpec{TaskID: p.TaskID, TenantID: p.TenantID, WorkerID: "worker-1", WorkerRole: "coder", Backend: p.Backend, Image: testImage, Limits: l,
		Capabilities: CapabilityPolicy{Shell: true, Network: NetworkPolicy{Mode: "offline"}}, Command: Command{Argv: []string{"/bin/sh", "-c", "printf result > /workspace/result.txt"}}, Validation: v, ExpectedArtifacts: []string{"result.txt"}}
	return p, s
}

type memoryRecorder struct {
	mu     sync.Mutex
	events []Event
	failOn string
}

func (m *memoryRecorder) Record(e Event) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e.Type == m.failOn {
		return errors.New("evidence unavailable")
	}
	m.events = append(m.events, e)
	return nil
}

type testBackend struct {
	calls          []string
	fail           string
	exit           int
	validationExit int
	wait           bool
	count          int
	artifact       []byte
	cleanupLive    bool
}

func (b *testBackend) Name() string { return "local-container" }
func (b *testBackend) step(s string) error {
	b.calls = append(b.calls, s)
	if b.fail == s {
		return errors.New("provider failed")
	}
	return nil
}
func (b *testBackend) Check(context.Context, TaskSpec) error { return b.step("check") }
func (b *testBackend) Create(_ context.Context, t TaskSpec) (ExecutionEnvironment, error) {
	return ExecutionEnvironment{ID: "env-1", Backend: b.Name(), Image: t.Image}, b.step("create")
}
func (b *testBackend) Start(context.Context, ExecutionEnvironment) error { return b.step("start") }
func (b *testBackend) Execute(ctx context.Context, _ ExecutionEnvironment, _ Command, _ int) (CommandResult, error) {
	b.count++
	err := b.step("execute")
	if b.wait {
		<-ctx.Done()
		return CommandResult{ExitCode: -1}, ctx.Err()
	}
	code := b.exit
	if b.count > 1 {
		code = b.validationExit
	}
	return CommandResult{ExitCode: code, Stdout: "tests passed"}, err
}
func (b *testBackend) Upload(context.Context, ExecutionEnvironment, string, []byte) error {
	return b.step("upload")
}
func (b *testBackend) Download(context.Context, ExecutionEnvironment, string, int) ([]byte, error) {
	data := b.artifact
	if data == nil {
		data = []byte("result")
	}
	return data, b.step("download")
}
func (b *testBackend) Stop(context.Context, ExecutionEnvironment) error { return b.step("stop") }
func (b *testBackend) Destroy(ctx context.Context, _ ExecutionEnvironment) error {
	b.cleanupLive = ctx.Err() == nil
	return b.step("destroy")
}
func (b *testBackend) Status(context.Context, ExecutionEnvironment) (string, error) {
	return "running", nil
}
func managerFixture(t *testing.T, p Policy, r Recorder, b ...Backend) *Manager {
	t.Helper()
	g, err := NewGuardian(p)
	if err != nil {
		t.Fatal(err)
	}
	m, err := NewManager(g, r, b...)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestGuardianRejectsEscalationBeforeProvider(t *testing.T) {
	cases := map[string]func(*TaskSpec){
		"cross tenant": func(s *TaskSpec) { s.TenantID++ }, "cross task": func(s *TaskSpec) { s.TaskID = "other" },
		"network internet": func(s *TaskSpec) { s.Capabilities.Network.Mode = "internet" },
		"network allowlist": func(s *TaskSpec) {
			s.Capabilities.Network = NetworkPolicy{Mode: "allowlist", Allow: []string{"github.com"}}
		},
		"network proxy":          func(s *TaskSpec) { s.Capabilities.Network.Mode = "proxy-only" },
		"offline with allowlist": func(s *TaskSpec) { s.Capabilities.Network.Allow = []string{"github.com"} },
		"secret":                 func(s *TaskSpec) { s.Capabilities.Secrets = []string{"github.read"} },
		"persistent":             func(s *TaskSpec) { s.Capabilities.Persistent = true }, "shell": func(s *TaskSpec) { s.Capabilities.Shell = false },
		"image": func(s *TaskSpec) { s.Image = "alpine:latest" }, "backend": func(s *TaskSpec) { s.Backend = "host" },
		"cpu": func(s *TaskSpec) { s.Limits.CPUs++ }, "ram": func(s *TaskSpec) { s.Limits.MemoryMiB++ },
		"disk": func(s *TaskSpec) { s.Limits.WorkspaceMiB++ }, "pids": func(s *TaskSpec) { s.Limits.PIDs++ },
		"timeout": func(s *TaskSpec) { s.Limits.TimeoutSeconds++ }, "output": func(s *TaskSpec) { s.Limits.OutputBytes++ },
		"artifacts": func(s *TaskSpec) { s.Limits.ArtifactBytes++ }, "retry": func(s *TaskSpec) { s.Limits.Retries = 1 },
		"zero timeout": func(s *TaskSpec) { s.Limits.TimeoutSeconds = 0 },
		"validation substitution": func(s *TaskSpec) {
			s.Validation = []Validation{{Name: "fake", Command: Command{Argv: []string{"true"}}}}
		},
		"no validation": func(s *TaskSpec) { s.Validation = nil }, "path traversal": func(s *TaskSpec) { s.ExpectedArtifacts = []string{"../outside"} },
		"absolute input":         func(s *TaskSpec) { s.Inputs = map[string][]byte{"/etc/profile": []byte("x")} },
		"oversized input":        func(s *TaskSpec) { s.Inputs = map[string][]byte{"file": make([]byte, s.Limits.ArtifactBytes+1)} },
		"credential input path":  func(s *TaskSpec) { s.Inputs = map[string][]byte{".env": []byte("fixture")} },
		"credential input value": func(s *TaskSpec) { s.Inputs = map[string][]byte{"source.py": []byte("ghp_" + strings.Repeat("a", 36))} },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			p, s := fixture(t)
			mutate(&s)
			b := &testBackend{}
			r := &memoryRecorder{}
			m := managerFixture(t, p, r, b)
			out, err := m.Run(context.Background(), s)
			if !errors.Is(err, ErrDenied) || out.Status != "denied" {
				t.Fatalf("outcome %s, error %v", out.Status, err)
			}
			if len(b.calls) != 0 {
				t.Errorf("denied task reached provider: %v", b.calls)
			}
			if len(r.events) == 0 || r.events[0].Type != "policy.decided" {
				t.Error("missing independent policy evidence")
			}
		})
	}
}

func TestGuardianPreservesBinaryInputs(t *testing.T) {
	p, s := fixture(t)
	s.Inputs = map[string][]byte{"asset.bin": {0, 0xff, 0xfe, 1, 2}}
	g, err := NewGuardian(p)
	if err != nil {
		t.Fatal(err)
	}
	if d := g.Admit(s); d.Outcome != Allow {
		t.Fatalf("binary fixture denied: %s", d.Reason)
	}
}

func TestGuardianHumanGateAndImmutablePolicy(t *testing.T) {
	p, _ := fixture(t)
	g, err := NewGuardian(p)
	if err != nil {
		t.Fatal(err)
	}
	p.Images[0] = "changed"
	p.Validation[0].Command.Argv[0] = "false"
	// Build an unmodified task independently because fixture shares its original
	// command slice deliberately, to exercise caller mutation isolation.
	_, s := fixture(t)
	if d := g.Admit(s); d.Outcome != Allow {
		t.Fatalf("caller changed guardian: %+v", d)
	}
	for _, kind := range []string{"git.push", "deploy", "production.mutate", "credentials.escalate", "scan.external", "customer.access", "infrastructure.persist", "host.destroy"} {
		r := ActionRequest{TaskID: s.TaskID, TenantID: s.TenantID, Kind: kind, Target: "scope-one"}
		d := g.Decide(r)
		if d.Outcome != RequireHuman {
			t.Errorf("%s = %s", kind, d.Outcome)
		}
		r.Target = "scope-two"
		if g.Decide(r).RequestDigest == d.RequestDigest {
			t.Error("approval digest not bound to exact scope")
		}
		r.TenantID++
		if g.Decide(r).Outcome != Deny {
			t.Error("cross tenant request accepted")
		}
	}
	m, _ := NewManager(g, &memoryRecorder{})
	if _, err := m.Authorize(ActionRequest{TaskID: s.TaskID, TenantID: s.TenantID, Kind: "deploy", Target: "production"}); !errors.Is(err, ErrApprovalRequired) {
		t.Fatalf("approval error: %v", err)
	}
}

func TestManagerLifecycleAndEvidence(t *testing.T) {
	p, s := fixture(t)
	s.Inputs = map[string][]byte{"input.txt": []byte("input")}
	b := &testBackend{}
	r := &memoryRecorder{}
	m := managerFixture(t, p, r, b)
	out, err := m.Run(context.Background(), s)
	if err != nil {
		t.Fatal(err)
	}
	if out.Status != "awaiting_review" || out.Approval != "pending" || len(out.Artifacts) != 1 || !out.Validation[0].Passed {
		t.Fatalf("unexpected result: %+v", out)
	}
	want := []string{"check", "create", "start", "upload", "execute", "execute", "download", "destroy"}
	if !reflect.DeepEqual(b.calls, want) {
		t.Errorf("calls %v", b.calls)
	}
	if !b.cleanupLive {
		t.Error("cleanup used cancelled context")
	}
	if r.events[len(r.events)-1].Type != "task.completed" {
		t.Error("missing completion evidence")
	}
	if _, err = m.Run(context.Background(), s); err == nil {
		t.Error("duplicate task replay accepted")
	}
}

func TestManagerFailureCleanup(t *testing.T) {
	for _, step := range []string{"check", "create", "start", "upload", "execute", "download", "destroy"} {
		t.Run(step, func(t *testing.T) {
			p, s := fixture(t)
			s.Inputs = map[string][]byte{"input": []byte("x")}
			b := &testBackend{fail: step}
			m := managerFixture(t, p, &memoryRecorder{}, b)
			out, err := m.Run(context.Background(), s)
			if err == nil {
				t.Fatal("provider failure accepted")
			}
			if step != "check" && b.calls[len(b.calls)-1] != "destroy" {
				t.Errorf("not destroyed: %v", b.calls)
			}
			if step == "destroy" && out.Status != "cleanup_failed" {
				t.Error("cleanup failure hidden")
			}
		})
	}
}
func TestNoAgentSelfReporting(t *testing.T) {
	for _, validation := range []bool{false, true} {
		t.Run(string(rune('0'+map[bool]int{false: 0, true: 1}[validation])), func(t *testing.T) {
			p, s := fixture(t)
			b := &testBackend{}
			if validation {
				b.validationExit = 1
			} else {
				b.exit = 137
			}
			out, err := managerFixture(t, p, &memoryRecorder{}, b).Run(context.Background(), s)
			if err == nil || out.Status == "awaiting_review" {
				t.Fatal("tests passed text overrode observed failed exit")
			}
		})
	}
}
func TestManagerCancellationAndTimeout(t *testing.T) {
	for _, cancelled := range []bool{true, false} {
		t.Run(map[bool]string{true: "cancel", false: "timeout"}[cancelled], func(t *testing.T) {
			p, s := fixture(t)
			b := &testBackend{wait: true}
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
			defer cancel()
			if cancelled {
				go func() { time.Sleep(5 * time.Millisecond); cancel() }()
			}
			out, err := managerFixture(t, p, &memoryRecorder{}, b).Run(ctx, s)
			if err == nil || !b.cleanupLive {
				t.Fatalf("err %v cleanup %v", err, b.cleanupLive)
			}
			want := "timed_out"
			if cancelled {
				want = "cancelled"
			}
			if out.Status != want {
				t.Errorf("status %s", out.Status)
			}
		})
	}
}
func TestEvidenceFailureStopsWork(t *testing.T) {
	for _, event := range []string{"policy.decided", "task.created", "environment.created", "command.completed", "environment.destroyed", "task.completed"} {
		t.Run(event, func(t *testing.T) {
			p, s := fixture(t)
			b := &testBackend{}
			r := &memoryRecorder{failOn: event}
			out, err := managerFixture(t, p, r, b).Run(context.Background(), s)
			if err == nil || out.Status == "awaiting_review" {
				t.Error("evidence failure accepted")
			}
			if event == "policy.decided" || event == "task.created" {
				if len(b.calls) > 0 {
					t.Error("ran without evidence")
				}
			} else if b.calls[len(b.calls)-1] != "destroy" {
				t.Error("missing cleanup")
			}
		})
	}
}
func TestArtifactsAreBoundedAndCredentialFree(t *testing.T) {
	for name, data := range map[string][]byte{"oversized": make([]byte, (1<<20)+1), "binary": {0xff}, "credential": []byte("ghp_" + strings.Repeat("A", 40))} {
		t.Run(name, func(t *testing.T) {
			p, s := fixture(t)
			b := &testBackend{artifact: data}
			out, err := managerFixture(t, p, &memoryRecorder{}, b).Run(context.Background(), s)
			if err == nil || len(out.Artifacts) != 0 {
				t.Error("unsafe artifact accepted")
			}
		})
	}
	if safeText("ghp_"+strings.Repeat("A", 40)) == "ghp_"+strings.Repeat("A", 40) {
		t.Error("credential not redacted")
	}
}
func TestUnknownProviderNeverFallsBack(t *testing.T) {
	p, s := fixture(t)
	_, err := managerFixture(t, p, &memoryRecorder{}).Run(context.Background(), s)
	if !errors.Is(err, ErrUnsupported) {
		t.Fatalf("error %v", err)
	}
}
func TestStrictJSONAndJournal(t *testing.T) {
	for _, input := range []string{`{"approved":true}`, `{"capabilities":{"host_mount":"/"}}`, `{} {}`} {
		var s TaskSpec
		if Decode(strings.NewReader(input), &s) == nil {
			t.Errorf("accepted %s", input)
		}
	}
	p := filepath.Join(t.TempDir(), "events.jsonl")
	j, err := NewJournal(p)
	if err != nil {
		t.Fatal(err)
	}
	if err = j.Record(Event{Type: "test"}); err != nil {
		t.Fatal(err)
	}
	if err = j.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = NewJournal(p); err == nil {
		t.Fatal("overwrote existing evidence")
	}
	fi, _ := os.Stat(p)
	if fi.Mode().Perm() != 0600 {
		t.Error("evidence permissions")
	}
}
func TestProcessTimeoutOutputAndEnvironment(t *testing.T) {
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("requires POSIX shell")
	}
	t.Setenv("ZDS_TEST_OPERATOR_SECRET", "synthetic-sentinel")
	r := processRunner{binary: "/bin/sh"}
	out, err := r.Run(context.Background(), process{Args: []string{"-c", `printf '%s' "${ZDS_TEST_OPERATOR_SECRET-unset}"; exit 9`}, Limit: 100})
	if err != nil || out.ExitCode != 9 || out.Stdout != "unset" {
		t.Fatalf("result %+v err %v", out, err)
	}
	out, err = r.Run(context.Background(), process{Args: []string{"-c", "while :; do printf 1234567890; done"}, Limit: 31})
	if !errors.Is(err, ErrOutputLimit) || !out.Truncated || len(out.Stdout)+len(out.Stderr) > 31 {
		t.Fatalf("output not bounded: %+v %v", out, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_, err = r.Run(ctx, process{Args: []string{"-c", "exec sleep 10"}, Limit: 10})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("timeout %v", err)
	}
}

type recordingRunner struct{ calls []process }

func (r *recordingRunner) Run(_ context.Context, p process) (CommandResult, error) {
	r.calls = append(r.calls, p)
	return CommandResult{}, nil
}
func TestPodmanAuthorityAndTransferBoundary(t *testing.T) {
	_, s := fixture(t)
	r := &recordingRunner{}
	b := &LocalContainerBackend{run: r, state: "/private/runtime"}
	e, err := b.Create(context.Background(), s)
	if err != nil {
		t.Fatal(err)
	}
	args := strings.Join(r.calls[0].Args, " ")
	for _, required := range []string{"--remote=false", "--pull=never", "--network=none", "--read-only", "--read-only-tmpfs=false", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--user=65534:65534", "--unsetenv-all", "--http-proxy=false", "--image-volume=ignore", "--pids-limit=64", "--memory=512m", "--memory-swap=512m", "--cpus=1", "--log-driver=none", "size=128m"} {
		if !strings.Contains(args, required) {
			t.Errorf("missing %s", required)
		}
	}
	for _, bad := range []string{"--privileged", "--network=host", "--volume", "docker.sock", "SSH_AUTH_SOCK"} {
		if strings.Contains(args, bad) {
			t.Errorf("unsafe %s", bad)
		}
	}
	for _, env := range r.calls[0].Env {
		if strings.Contains(env, "SECRET") || strings.Contains(env, "TOKEN") || strings.Contains(env, "SSH_") {
			t.Error("operator credentials")
		}
	}
	name := "a; touch HOST"
	if err = b.Upload(context.Background(), e, name, []byte("payload")); err != nil {
		t.Fatal(err)
	}
	last := r.calls[len(r.calls)-1]
	if last.Args[len(last.Args)-1] != "/workspace/"+name || !bytes.Equal(last.Input, []byte("payload")) {
		t.Error("upload interpolated path")
	}
	n := len(r.calls)
	if _, err = b.Download(context.Background(), e, "../../etc/shadow", 100); !errors.Is(err, ErrDenied) || len(r.calls) != n {
		t.Error("path traversal reached runtime")
	}
}
