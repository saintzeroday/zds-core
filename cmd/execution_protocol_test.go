package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	e "github.com/saintzeroday/zds-core/pkg/execution"
)

type protocolCLIBackend struct {
	prepared    e.PreparedReceipt
	calls       []string
	mode        string
	cancel      context.CancelFunc
	cleanupLive bool
}

func (b *protocolCLIBackend) Name() string { return "local-container" }
func (b *protocolCLIBackend) Check(context.Context, e.TaskSpec) error {
	b.calls = append(b.calls, "check")
	return nil
}
func (b *protocolCLIBackend) PlannedEnvironment(e.TaskSpec) (e.ExecutionEnvironment, error) {
	return b.prepared.Environment, nil
}
func (b *protocolCLIBackend) Create(context.Context, e.TaskSpec) (e.ExecutionEnvironment, error) {
	b.calls = append(b.calls, "create")
	raw, err := os.ReadFile(b.prepared.Evidence.EventsFile)
	if err != nil || !bytes.Contains(raw, []byte(`"type":"environment.prepared"`)) {
		return e.ExecutionEnvironment{}, errors.New("no durable planned environment")
	}
	return b.prepared.Environment, nil
}
func (b *protocolCLIBackend) Start(context.Context, e.ExecutionEnvironment) error {
	b.calls = append(b.calls, "start")
	return nil
}
func (b *protocolCLIBackend) Execute(ctx context.Context, _ e.ExecutionEnvironment, _ e.Command, _ int) (e.CommandResult, error) {
	b.calls = append(b.calls, "execute")
	switch b.mode {
	case "cancel":
		b.cancel()
		return e.CommandResult{ExitCode: -1}, ctx.Err()
	case "candidate":
		return e.CommandResult{ExitCode: 19}, nil
	case "output":
		return e.CommandResult{ExitCode: -1, Truncated: true}, e.ErrOutputLimit
	case "result-fault":
		if err := os.WriteFile(b.prepared.Evidence.ResultFile, []byte("fixture storage collision"), 0600); err != nil {
			return e.CommandResult{}, err
		}
	case "terminal-fault":
		if err := os.WriteFile(b.prepared.Evidence.TerminalFile, []byte("fixture storage collision"), 0600); err != nil {
			return e.CommandResult{}, err
		}
	}
	return e.CommandResult{}, nil
}
func (b *protocolCLIBackend) Upload(context.Context, e.ExecutionEnvironment, string, []byte) error {
	return nil
}
func (b *protocolCLIBackend) Download(context.Context, e.ExecutionEnvironment, string, int) ([]byte, error) {
	return []byte("independent fixture artifact\n"), nil
}
func (b *protocolCLIBackend) Stop(context.Context, e.ExecutionEnvironment) error { return nil }
func (b *protocolCLIBackend) Destroy(ctx context.Context, _ e.ExecutionEnvironment) error {
	b.calls = append(b.calls, "destroy")
	b.cleanupLive = ctx.Err() == nil
	if b.mode == "cleanup" {
		return errors.New("fixture cleanup failed")
	}
	return nil
}
func (b *protocolCLIBackend) Status(context.Context, e.ExecutionEnvironment) (string, error) {
	return "running", nil
}
func protocolCLIFixture(t *testing.T) (string, e.Policy, e.TaskSpec) {
	t.Helper()
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("private protocol ownership unsupported")
	}
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	l := e.DefaultLimits()
	v := []e.Validation{{Name: "fixture-validation", Command: e.Command{Argv: []string{"not-executed-validation"}}}}
	p := e.Policy{Version: "v1", TaskID: "fixture-task", TenantID: 7, Backend: "local-container", Images: []string{"sha256:" + strings.Repeat("a", 64)}, Max: l, Shell: true, Validation: v}
	task := e.TaskSpec{TaskID: p.TaskID, TenantID: p.TenantID, WorkerID: "fixture-worker", WorkerRole: "coder", Backend: p.Backend, Image: p.Images[0], Limits: l, Command: e.Command{Argv: []string{"not-executed-worker"}}, Capabilities: e.CapabilityPolicy{Shell: true, Network: e.NetworkPolicy{Mode: "offline"}}, Validation: v, ExpectedArtifacts: []string{"result.txt"}}
	return root, p, task
}
func TestExecutionProtocolV1CurrentCLI(t *testing.T) {
	for _, mode := range []string{"success", "denied", "capacity", "unsupported", "candidate", "output", "cancel", "cleanup", "result-fault", "terminal-fault"} {
		t.Run(mode, func(t *testing.T) {
			root, p, task := protocolCLIFixture(t)
			if mode == "denied" {
				task.TenantID++
			}
			for name, value := range map[string]any{"task.json": task, "policy.json": p, "capacity.json": e.Capacity{CPUs: 1, MemoryMiB: 64, WorkspaceMiB: 128, Tasks: 1}} {
				raw, err := json.MarshalIndent(value, "", "  ")
				if err != nil {
					t.Fatal(err)
				}
				if err = os.WriteFile(filepath.Join(root, name), append(raw, '\n'), 0600); err != nil {
					t.Fatal(err)
				}
			}
			factoryCalls := 0
			backend := &protocolCLIBackend{mode: mode}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			backend.cancel = cancel
			factory := func(_ string, prepared e.PreparedReceipt) (e.Backend, error) {
				factoryCalls++
				raw, err := os.ReadFile(prepared.Evidence.PreparedFile)
				if err != nil || e.BytesSHA256(raw) == "" {
					t.Fatal("factory before durable prepared")
				}
				backend.prepared = prepared
				if mode == "unsupported" {
					return nil, e.ErrUnsupported
				}
				return backend, nil
			}
			c := newExecutionCommandWithProtocolBackend(factory)
			var stdout, stderr bytes.Buffer
			c.SetOut(&stdout)
			c.SetErr(&stderr)
			args := []string{"--protocol-version", "1", "--attempt-id", "attempt-1", "--evidence-root", root, "--task", filepath.Join(root, "task.json"), "--policy", filepath.Join(root, "policy.json"), "--runtime-dir", filepath.Join(root, "unused-runtime")}
			if mode == "capacity" {
				args = append(args, "--host-capacity", filepath.Join(root, "capacity.json"))
			}
			c.SetArgs(args)
			err := c.ExecuteContext(ctx)
			if mode == "terminal-fault" {
				if err == nil || stdout.Len() != 0 {
					t.Fatalf("lost terminal falsely returned: %v %s", err, stdout.String())
				}
				return
			}
			var terminal e.TerminalReceipt
			if decodeErr := json.Unmarshal(stdout.Bytes(), &terminal); decodeErr != nil {
				t.Fatalf("receipt %s: %v (run %v)", stdout.String(), decodeErr, err)
			}
			preparedRaw, readErr := os.ReadFile(terminal.Evidence.PreparedFile)
			if readErr != nil || terminal.PreparedSHA256 != e.BytesSHA256(preparedRaw) {
				t.Fatalf("prepared binding: %v", readErr)
			}
			taskRaw, _ := os.ReadFile(filepath.Join(root, "task.json"))
			policyRaw, _ := os.ReadFile(filepath.Join(root, "policy.json"))
			if terminal.TaskFileSHA256 != e.BytesSHA256(taskRaw) || terminal.PolicyFileSHA256 != e.BytesSHA256(policyRaw) || terminal.RequestDigest != e.TaskDigest(task) {
				t.Fatal("raw/resolved binding changed")
			}
			stored, readErr := os.ReadFile(terminal.Evidence.TerminalFile)
			if readErr != nil || !bytes.Equal(stored, stdout.Bytes()) {
				t.Fatalf("terminal stdout/file: %v", readErr)
			}
			switch mode {
			case "success":
				if err != nil || terminal.Status != "awaiting_review" || terminal.Approval != "pending" || terminal.EffectsStatus != "completed" || terminal.CleanupStatus != "verified_destroyed" || len(terminal.Artifacts) != 1 {
					t.Fatalf("success: %+v %v", terminal, err)
				}
			case "denied":
				if err == nil || factoryCalls != 0 || terminal.ErrorCode != "denied" || terminal.EffectsStatus != "none" {
					t.Fatalf("denial: %+v %v calls=%d", terminal, err, factoryCalls)
				}
			case "capacity":
				if err == nil || len(backend.calls) != 0 || terminal.ErrorCode != "capacity_unavailable" || terminal.EffectsStatus != "none" {
					t.Fatalf("capacity: %+v %v %v", terminal, err, backend.calls)
				}
			case "unsupported":
				if err == nil || terminal.ErrorCode != "unsupported" || terminal.EffectsStatus != "none" {
					t.Fatalf("unsupported: %+v %v", terminal, err)
				}
			case "candidate":
				if err == nil || terminal.ErrorCode != "candidate_failed" || terminal.EffectsStatus != "possible" {
					t.Fatalf("candidate: %+v %v", terminal, err)
				}
			case "output":
				if err == nil || terminal.ErrorCode != "output_limit" {
					t.Fatalf("output: %+v %v", terminal, err)
				}
			case "cancel":
				if err == nil || terminal.ErrorCode != "cancelled" || terminal.Status != "cancelled" || !backend.cleanupLive || terminal.CleanupStatus != "verified_destroyed" {
					t.Fatalf("cancel: %+v %v", terminal, err)
				}
			case "cleanup":
				if err == nil || terminal.ErrorCode != "cleanup_failed" || terminal.CleanupStatus != "failed" {
					t.Fatalf("cleanup: %+v %v", terminal, err)
				}
			case "result-fault":
				if err == nil || terminal.ErrorCode != "evidence_failed" || terminal.EvidenceStatus != "incomplete" || terminal.ResultSHA256 != "" {
					t.Fatalf("result persistence: %+v %v", terminal, err)
				}
			}
			if mode != "denied" && mode != "capacity" && mode != "unsupported" && !backend.cleanupLive {
				t.Fatal("cleanup context was cancelled")
			}
			second := newExecutionCommandWithProtocolBackend(factory)
			second.SetArgs(args)
			second.SetOut(&bytes.Buffer{})
			second.SetErr(&bytes.Buffer{})
			before := factoryCalls
			if err = second.Execute(); err == nil || factoryCalls != before {
				t.Fatalf("same attempt replay: %v calls=%d/%d", err, factoryCalls, before)
			}
		})
	}
}
func TestExecutionCapabilitiesNeverTouchesDefaultsOrRuntime(t *testing.T) {
	oldDB, oldData := dbPath, dataDirFlag
	defer func() { dbPath, dataDirFlag = oldDB, oldData }()
	dbPath = "must-not-be-resolved"
	dataDirFlag = "also-invalid-if-resolved"
	c := newExecutionCommandWithProtocolBackend(func(string, e.PreparedReceipt) (e.Backend, error) {
		t.Fatal("capabilities constructed backend")
		return nil, nil
	})
	var out bytes.Buffer
	c.SetOut(&out)
	c.SetArgs([]string{"capabilities"})
	if err := c.Execute(); err != nil {
		t.Fatal(err)
	}
	if dbPath != "must-not-be-resolved" {
		t.Fatal("query touched default path")
	}
	var v map[string]any
	if err := json.Unmarshal(out.Bytes(), &v); err != nil || v["runtime_verified"] != false || v["protocol"] != e.ProtocolName {
		t.Fatalf("capabilities: %s %v", out.String(), err)
	}
}
func TestExecutionProtocolInputRefusesAmbiguousAndSymlink(t *testing.T) {
	root, p, task := protocolCLIFixture(t)
	for _, name := range []string{"policy", "task"} {
		var v any = task
		if name == "policy" {
			v = p
		}
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(root, name+".json")
		if err = os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		link := path + ".link"
		if err = os.Symlink(path, link); err != nil {
			t.Fatal(err)
		}
		var decoded any
		if name == "task" {
			decoded = &e.TaskSpec{}
		} else {
			decoded = &e.Policy{}
		}
		if _, err = readExecutionProtocolJSON(link, 12<<20, decoded); err == nil {
			t.Fatal("v1 followed input symlink")
		}
	}
}
