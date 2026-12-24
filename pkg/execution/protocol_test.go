package execution

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

func protocolRoot(t *testing.T) string {
	t.Helper()
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("protocol file ownership unsupported")
	}
	p, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(p, 0700); err != nil {
		t.Fatal(err)
	}
	return p
}
func preparedFixture(t *testing.T) (*AttemptReceiptStore, Policy, TaskSpec) {
	t.Helper()
	p, task := fixture(t)
	s, err := PrepareAttempt(protocolRoot(t), "attempt-1", task, strings.Repeat("a", 64), strings.Repeat("b", 64), "", strings.Repeat("c", 64))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s, p, task
}
func TestProtocolReceiptExclusiveBindingAndModes(t *testing.T) {
	s, _, task := preparedFixture(t)
	p := s.Prepared
	if p.RequestDigest != TaskDigest(task) || p.Environment.ID != "zds-"+p.OwnershipDigest[:32] || p.MaxRuntimeSeconds != task.Limits.TimeoutSeconds+30 {
		t.Fatalf("binding: %+v", p)
	}
	raw, err := os.ReadFile(p.Evidence.PreparedFile)
	if err != nil || BytesSHA256(raw) != s.PreparedSHA256 {
		t.Fatalf("prepared bytes: %v", err)
	}
	info, err := os.Stat(p.Evidence.PreparedFile)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("mode: %v %v", info, err)
	}
	if _, err = PrepareAttempt(filepath.Dir(p.Evidence.AttemptDir), p.AttemptID, task, p.TaskFileSHA256, p.PolicyFileSHA256, "", p.CoreBinarySHA256); err == nil {
		t.Fatal("attempt replay admitted")
	}
	if err = s.Write("prepared.json", []byte("overwrite")); err == nil {
		t.Fatal("prepared overwritten")
	}
	if err = s.Write("../outside", nil); err == nil {
		t.Fatal("path escape accepted")
	}
	terminal := TerminalReceipt{PreparedReceipt: p, PreparedSHA256: s.PreparedSHA256, Status: "denied", Artifacts: []ReceiptArtifact{}}
	terminal.Phase = "terminal"
	b, err := s.WriteTerminal(terminal)
	if err != nil {
		t.Fatal(err)
	}
	var got TerminalReceipt
	if err = json.Unmarshal(b, &got); err != nil || got.Phase != "terminal" || got.PreparedSHA256 != s.PreparedSHA256 {
		t.Fatalf("terminal: %+v %v", got, err)
	}
}
func TestProtocolReceiptRejectsUnsafeRoots(t *testing.T) {
	_, task := fixture(t)
	base := protocolRoot(t)
	loose := filepath.Join(base, "loose")
	if err := os.Mkdir(loose, 0755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(base, link); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"relative", loose, link, filepath.Join(link, "child")} {
		if s, err := PrepareAttempt(path, "attempt", task, strings.Repeat("a", 64), strings.Repeat("b", 64), "", strings.Repeat("c", 64)); err == nil {
			s.Close()
			t.Fatalf("unsafe root accepted: %s", path)
		}
	}
}

type faultReceiptFile struct {
	writeErr, syncErr, closeErr error
	short                       bool
	closed                      bool
}

func (f *faultReceiptFile) Write(b []byte) (int, error) {
	if f.writeErr != nil {
		return 0, f.writeErr
	}
	if f.short {
		return len(b) - 1, nil
	}
	return len(b), nil
}
func (f *faultReceiptFile) Sync() error  { return f.syncErr }
func (f *faultReceiptFile) Close() error { f.closed = true; return f.closeErr }
func TestProtocolReceiptWriteFailures(t *testing.T) {
	for _, name := range []string{"short", "disk-full", "sync", "close", "directory-sync", "write-plus-close"} {
		t.Run(name, func(t *testing.T) {
			f := &faultReceiptFile{}
			syncDir := false
			var want error
			switch name {
			case "short":
				f.short = true
				want = io.ErrShortWrite
			case "disk-full":
				f.writeErr = syscall.ENOSPC
				want = syscall.ENOSPC
			case "sync":
				f.syncErr = syscall.EIO
				want = syscall.EIO
			case "close":
				f.closeErr = syscall.EIO
				want = syscall.EIO
			case "write-plus-close":
				f.writeErr = syscall.ENOSPC
				f.closeErr = syscall.EIO
				want = syscall.ENOSPC
			case "directory-sync":
				want = syscall.EIO
			}
			err := writeReceiptFile(f, []byte("fixture"), func() error {
				syncDir = true
				if name == "directory-sync" {
					return syscall.EIO
				}
				return nil
			})
			if !errors.Is(err, want) || !f.closed {
				t.Fatalf("failure dropped: %v closed=%v", err, f.closed)
			}
			if name == "write-plus-close" && !errors.Is(err, syscall.EIO) {
				t.Fatal("close failure dropped")
			}
			if name != "directory-sync" && syncDir {
				t.Fatal("advanced after failed file persistence")
			}
		})
	}
}
func TestProtocolJSONStrictAndLegacyCompatibility(t *testing.T) {
	_, task := fixture(t)
	valid, err := json.Marshal(task)
	if err != nil {
		t.Fatal(err)
	}
	var decoded TaskSpec
	if err = DecodeProtocolJSON(valid, &decoded); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{strings.Replace(string(valid), `"task_id":`, `"TASK_ID":`, 1), strings.Replace(string(valid), `"task_id":`, `"task_id":"first","task_id":`, 1), string(valid) + ` {}`, strings.Replace(string(valid), `"worker_id":`, `"approved":true,"worker_id":`, 1), strings.Replace(string(valid), `"prompt":""`, `"prompt":"\ud800"`, 1), strings.Replace(string(valid), `"prompt":""`, `"prompt":null`, 1), strings.Replace(string(valid), `"prompt":"",`, ``, 1)} {
		if err = DecodeProtocolJSON([]byte(bad), &decoded); err == nil {
			t.Fatalf("ambiguous input accepted: %s", bad)
		}
	}
	if err = Decode(strings.NewReader(`{"TASK_ID":"first","task_id":"last"}`), &decoded); err != nil || decoded.TaskID != "last" {
		t.Fatal("legacy JSON behavior changed")
	}
}

type lifetimeRunner struct {
	calls     []process
	help      string
	existing  bool
	ownership string
	image     string
	createErr bool
}

func (r *lifetimeRunner) Run(_ context.Context, p process) (CommandResult, error) {
	r.calls = append(r.calls, p)
	a := strings.Join(p.Args, " ")
	switch {
	case strings.Contains(a, "info --format"):
		return CommandResult{Stdout: "true v2"}, nil
	case strings.Contains(a, "create --help"):
		return CommandResult{Stdout: r.help}, nil
	case strings.Contains(a, "container exists"):
		if r.existing {
			return CommandResult{}, nil
		}
		return CommandResult{ExitCode: 1}, nil
	case strings.Contains(a, "inspect --format"):
		return CommandResult{Stdout: r.ownership + " " + r.image}, nil
	case strings.Contains(a, "create --name"):
		if r.createErr {
			return CommandResult{}, errors.New("partial create")
		}
		return CommandResult{}, nil
	}
	return CommandResult{}, nil
}
func TestAttemptBackendRequiresTTLAndBindsOwnership(t *testing.T) {
	s, _, task := preparedFixture(t)
	r := &lifetimeRunner{help: "--timeout uint --stop-timeout uint --label string", ownership: s.Prepared.OwnershipDigest, image: task.Image}
	b, err := NewAttemptContainerBackend(&LocalContainerBackend{run: r, state: "/private/fixture-runtime"}, s.Prepared)
	if err != nil {
		t.Fatal(err)
	}
	if err = b.Check(context.Background(), task); err != nil {
		t.Fatal(err)
	}
	e, err := b.Create(context.Background(), task)
	if err != nil || e != s.Prepared.Environment {
		t.Fatalf("create: %+v %v", e, err)
	}
	last := r.calls[len(r.calls)-1]
	args := strings.Join(last.Args, " ")
	for _, part := range []string{"--name " + e.ID, "--timeout=330", "--stop-timeout=0", "--label=io.zds.ownership=" + s.Prepared.OwnershipDigest, "--label=io.zds.task=" + task.TaskID, "--label=io.zds.tenant=7", task.Image + " 360"} {
		if !strings.Contains(args, part) {
			t.Fatalf("missing %s: %s", part, args)
		}
	}
	r.existing = true
	if err = b.Start(context.Background(), e); err != nil {
		t.Fatal(err)
	}
	r.ownership = "foreign"
	count := len(r.calls)
	if err = b.Destroy(context.Background(), e); !errors.Is(err, ErrDenied) {
		t.Fatalf("foreign cleanup: %v", err)
	}
	for _, p := range r.calls[count:] {
		if strings.Contains(strings.Join(p.Args, " "), "rm --force") {
			t.Fatal("removed foreign environment")
		}
	}
	r.existing = false
	r.help = "--timeout-similar uint --label string --stop-timeout uint"
	if err = b.Check(context.Background(), task); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("missing TTL: %v", err)
	}
	r.help = "--timeout uint --label string --stop-timeout uint"
	r.existing = true
	if err = b.Check(context.Background(), task); !errors.Is(err, ErrDenied) {
		t.Fatalf("adopted existing: %v", err)
	}
	task.WorkerID = "different"
	if _, err = b.PlannedEnvironment(task); !errors.Is(err, ErrDenied) {
		t.Fatal("changed request accepted")
	}
}

type plannedTestBackend struct {
	*testBackend
	rec   *memoryRecorder
	image string
}

func (b *plannedTestBackend) PlannedEnvironment(TaskSpec) (ExecutionEnvironment, error) {
	return ExecutionEnvironment{ID: "env-1", Backend: b.Name(), Image: b.image}, nil
}
func (b *plannedTestBackend) Create(ctx context.Context, t TaskSpec) (ExecutionEnvironment, error) {
	found := false
	for _, e := range b.rec.events {
		if e.Type == "environment.prepared" {
			found = true
		}
	}
	if !found {
		return ExecutionEnvironment{}, errors.New("create before durable identity")
	}
	return b.testBackend.Create(ctx, t)
}
func TestManagerPreparedIdentityBeforeCreate(t *testing.T) {
	for _, failure := range []string{"", "environment.prepared"} {
		t.Run("failure="+failure, func(t *testing.T) {
			p, task := fixture(t)
			rec := &memoryRecorder{failOn: failure}
			b := &plannedTestBackend{testBackend: &testBackend{}, rec: rec, image: task.Image}
			m := managerFixture(t, p, rec, b)
			_, err := m.Run(context.Background(), task)
			if failure == "" && err != nil {
				t.Fatal(err)
			}
			if failure != "" {
				if err == nil {
					t.Fatal("evidence failure ignored")
				}
				for _, call := range b.calls {
					if call == "create" {
						t.Fatal("create after identity persistence failure")
					}
				}
			}
		})
	}
}
