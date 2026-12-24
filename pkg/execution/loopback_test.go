package execution

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/pkg/egress"
	"github.com/saintzeroday/zds-core/pkg/modelrouter"
)

type loopbackRecorder struct {
	mu     sync.Mutex
	events []Event
	fail   bool
}

func (r *loopbackRecorder) Record(e Event) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fail {
		return errors.New("audit unavailable")
	}
	r.events = append(r.events, e)
	return nil
}
func loopbackTask(t *testing.T, b *LoopbackHTTPBackend) (Policy, TaskSpec) {
	t.Helper()
	raw, _, err := egress.PrepareLoopbackConfig(modelrouter.ClassificationPublic, true, "")
	if err != nil {
		t.Fatal(err)
	}
	task := TaskSpec{TaskID: "loopback-task", TenantID: 1, WorkerID: "worker", WorkerRole: "remediation", Backend: b.Name(), Image: b.Image(), Limits: DefaultLimits(), Command: Command{Argv: []string{loopbackPut}}, Validation: []Validation{{Name: loopbackRead, Command: Command{Argv: []string{loopbackRead}}}}, Inputs: map[string][]byte{"config.json": raw}, ExpectedArtifacts: []string{"response.json"}, Capabilities: CapabilityPolicy{Network: NetworkPolicy{Mode: "loopback", Allow: []string{b.Endpoint()}}}}
	return Policy{Version: "v1", TenantID: 1, TaskID: task.TaskID, Backend: b.Name(), Images: []string{b.Image()}, Max: task.Limits, Validation: task.Validation, LoopbackURL: b.Endpoint()}, task
}
func TestLoopbackRealEffectAndIndependentReadback(t *testing.T) {
	var mu sync.Mutex
	state := []byte(`{"secure":false}`)
	puts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.URL.Path != "/config" {
			t.Error("wrong path")
		}
		if r.Method == http.MethodPut {
			state, _ = io.ReadAll(r.Body)
			puts++
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(state)
	}))
	defer server.Close()
	recorder := &loopbackRecorder{}
	b, err := NewLoopbackHTTPBackend(server.URL+"/config", recorder)
	if err != nil {
		t.Fatal(err)
	}
	p, task := loopbackTask(t, b)
	g, err := NewGuardian(p)
	if err != nil {
		t.Fatal(err)
	}
	before, err := b.Observe(context.Background(), 1, task.TaskID)
	if err != nil || string(before) != `{"secure":false}` {
		t.Fatalf("before %s %v", before, err)
	}
	manager, err := NewManager(g, recorder, b)
	if err != nil {
		t.Fatal(err)
	}
	result, err := manager.Run(context.Background(), task)
	if err != nil || result.Status != "awaiting_review" {
		t.Fatalf("result %+v error %v", result, err)
	}
	after, err := b.Observe(context.Background(), 1, task.TaskID)
	if err != nil || !bytes.Equal(after, task.Inputs["config.json"]) {
		t.Fatalf("after %s %v", after, err)
	}
	if len(result.Artifacts) != 1 || !bytes.Equal(result.Artifacts[0].Data, after) {
		t.Fatal("missing observed artifact")
	}
	if _, err = manager.Run(context.Background(), task); err == nil {
		t.Fatal("manager replay allowed")
	}
	mu.Lock()
	if puts != 1 {
		t.Fatalf("puts=%d", puts)
	}
	state = []byte(`{"secure":false}`)
	mu.Unlock()
	failedReadback, err := b.Observe(context.Background(), 1, task.TaskID)
	if err != nil || bytes.Equal(failedReadback, after) {
		t.Fatal("readback returned stale executed result")
	}
	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	n := 0
	for _, e := range recorder.events {
		if e.Type == "egress.loopback" {
			n++
		}
	}
	if n != 5 {
		t.Fatalf("egress count %d", n)
	}
}
func TestLoopbackDestinationAndProfileDenied(t *testing.T) {
	recorder := &loopbackRecorder{}
	for _, endpoint := range []string{"http://localhost:1234/config", "http://127.0.0.2:1234/config", "http://[::1]:1234/config", "http://127.0.0.1:0/config", "http://127.0.0.1:1234/other", "http://127.0.0.1:1234/config?q=x", "http://user@127.0.0.1:1234/config", "https://127.0.0.1:1234/config", "http://127.0.0.1:01234/config", "http://example.com:1234/config"} {
		if _, err := NewLoopbackHTTPBackend(endpoint, recorder); err == nil {
			t.Fatalf("accepted %s", endpoint)
		}
	}
	b, err := NewLoopbackHTTPBackend("http://127.0.0.1:1234/config", recorder)
	if err != nil {
		t.Fatal(err)
	}
	p, original := loopbackTask(t, b)
	g, err := NewGuardian(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		change func(*TaskSpec)
	}{
		{"shell", func(s *TaskSpec) { s.Capabilities.Shell = true }},
		{"command", func(s *TaskSpec) { s.Command.Argv = []string{"sh"} }},
		{"destination", func(s *TaskSpec) { s.Capabilities.Network.Allow = []string{"http://127.0.0.1:1235/config"} }},
		{"offline label", func(s *TaskSpec) { s.Capabilities.Network.Mode = "offline" }},
		{"retry", func(s *TaskSpec) { s.Limits.Retries = 1 }},
		{"secret", func(s *TaskSpec) { s.Capabilities.Secrets = []string{"credential"} }},
		{"persist", func(s *TaskSpec) { s.Capabilities.Persistent = true }},
		{"validation", func(s *TaskSpec) { s.Validation = nil }},
		{"artifact", func(s *TaskSpec) { s.ExpectedArtifacts = []string{"outside"} }},
		{"unsafe config", func(s *TaskSpec) { s.Inputs = map[string][]byte{"config.json": []byte(`{"secure":false}`)} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			task := original
			tc.change(&task)
			if g.Admit(task).Outcome != Deny {
				t.Fatal("guardian allowed profile")
			}
			if b.ValidateTask(task) == nil {
				t.Fatal("backend allowed profile")
			}
		})
	}
	p.Shell = true
	if _, err := NewGuardian(p); err == nil {
		t.Fatal("guardian accepted loopback shell")
	}
}
func TestLoopbackHTTPFailuresAndAudit(t *testing.T) {
	for _, tc := range []struct {
		name        string
		handler     http.HandlerFunc
		wantTimeout bool
	}{
		{"status", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) }, false},
		{"malformed", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("not json")) }, false},
		{"duplicate", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{"secure":true,"secure":false}`)) }, false},
		{"oversize", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(bytes.Repeat([]byte("x"), 4097)) }, false},
		{"secret", func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"secure":true,"note":"-----BEGIN PRIVATE KEY-----"}`))
		}, false},
		{"redirect", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://127.0.0.1:1/config", http.StatusTemporaryRedirect)
		}, false},
		{"timeout", func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(tc.handler)
			defer server.Close()
			b, err := NewLoopbackHTTPBackend(server.URL+"/config", &loopbackRecorder{})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
			defer cancel()
			raw, err := b.Observe(ctx, 1, "task")
			if err == nil || raw != nil {
				t.Fatal("failure accepted")
			}
			if tc.wantTimeout && !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("timeout %v", err)
			}
		})
	}
	var called atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { called.Add(1); _, _ = w.Write([]byte(`{"secure":true}`)) }))
	defer server.Close()
	b, err := NewLoopbackHTTPBackend(server.URL+"/config", &loopbackRecorder{fail: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = b.Observe(context.Background(), 1, "task"); err == nil {
		t.Fatal("audit failure ignored")
	}
	if called.Load() != 0 {
		t.Fatal("network before audit")
	}
}
func TestLoopbackSuccessfulPutFailedVerificationAndNoReplay(t *testing.T) {
	var calls atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			calls.Add(1)
			_, _ = w.Write([]byte(`{"secure":true}`))
			return
		}
		_, _ = w.Write([]byte(`{"secure":false}`))
	}))
	defer server.Close()
	b, err := NewLoopbackHTTPBackend(server.URL+"/config", &loopbackRecorder{})
	if err != nil {
		t.Fatal(err)
	}
	p, task := loopbackTask(t, b)
	e, err := b.Create(context.Background(), task)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Destroy(context.Background(), e)
	if err = b.Upload(context.Background(), e, "config.json", task.Inputs["config.json"]); err != nil {
		t.Fatal(err)
	}
	if _, err = b.Execute(context.Background(), e, task.Command, 4096); err != nil {
		t.Fatal(err)
	}
	if _, err = b.Execute(context.Background(), e, task.Command, 4096); !errors.Is(err, ErrDenied) {
		t.Fatal("put replay allowed")
	}
	if _, err = b.Execute(context.Background(), e, task.Validation[0].Command, 4096); err == nil {
		t.Fatal("false readback verified")
	}
	if calls.Load() != 1 {
		t.Fatal("duplicate put")
	}
	g, err := NewGuardian(p)
	if err != nil {
		t.Fatal(err)
	}
	m, err := NewManager(g, &loopbackRecorder{}, b)
	if err != nil {
		t.Fatal(err)
	}
	result, err := m.Run(context.Background(), task)
	if err == nil || result.Evaluation != "validation_failed" || result.Status == "awaiting_review" {
		t.Fatalf("false success %+v %v", result, err)
	}
}

func TestLoopbackRedirectCannotReachSecondDestination(t *testing.T) {
	var reached atomic.Int64
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached.Add(1)
		_, _ = w.Write([]byte(`{"secure":true}`))
	}))
	defer destination.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, destination.URL+"/config", http.StatusTemporaryRedirect)
	}))
	defer origin.Close()
	backend, err := NewLoopbackHTTPBackend(origin.URL+"/config", &loopbackRecorder{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = backend.Observe(context.Background(), 1, "readback"); err == nil {
		t.Fatal("redirect accepted")
	}
	if reached.Load() != 0 {
		t.Fatal("redirect escaped destination pin")
	}
}

func TestLoopbackConcurrentPutClaimsOnce(t *testing.T) {
	var requests atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_, _ = w.Write([]byte(`{"secure":true}`))
	}))
	defer server.Close()
	backend, err := NewLoopbackHTTPBackend(server.URL+"/config", &loopbackRecorder{})
	if err != nil {
		t.Fatal(err)
	}
	_, task := loopbackTask(t, backend)
	environment, err := backend.Create(context.Background(), task)
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Destroy(context.Background(), environment)
	if err = backend.Upload(context.Background(), environment, "config.json", task.Inputs["config.json"]); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var successes atomic.Int64
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := backend.Execute(context.Background(), environment, task.Command, 4096)
			if err == nil {
				successes.Add(1)
			} else if !errors.Is(err, ErrDenied) {
				t.Errorf("unexpected execution error: %v", err)
			}
		}()
	}
	wg.Wait()
	if successes.Load() != 1 || requests.Load() != 1 {
		t.Fatalf("success=%d requests=%d", successes.Load(), requests.Load())
	}
}

func TestLoopbackDoesNotWidenClassificationScope(t *testing.T) {
	var requests atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_, _ = w.Write([]byte(`{"secure":true}`))
	}))
	defer server.Close()
	backend, err := NewLoopbackHTTPBackend(server.URL+"/config", &loopbackRecorder{})
	if err != nil {
		t.Fatal(err)
	}
	for _, class := range []modelrouter.Classification{modelrouter.ClassificationConfidential, modelrouter.ClassificationRestricted, "UNKNOWN"} {
		ctx, _ := modelrouter.WithClassification(context.Background(), class, modelrouter.ClassificationPolicy{class: []string{"fixture"}})
		if _, err = backend.Observe(ctx, 1, "readback"); !errors.Is(err, ErrDenied) {
			t.Fatalf("scope %s accepted", class)
		}
	}
	if requests.Load() != 0 {
		t.Fatal("classification denial performed network request")
	}
}

func TestLoopbackAuthorityPinsActionDestination(t *testing.T) {
	b, err := NewLoopbackHTTPBackend("http://127.0.0.1:1234/config", &loopbackRecorder{})
	if err != nil {
		t.Fatal(err)
	}
	p, task := loopbackTask(t, b)
	g, err := NewGuardian(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"execute", "validate"} {
		command := task.Command
		if kind == "validate" {
			command = task.Validation[0].Command
		}
		for _, target := range []string{"", "http://example.com/config", "http://127.0.0.1:4321/config", "loopback-1", b.Endpoint()} {
			decision := g.Decide(ActionRequest{TenantID: task.TenantID, TaskID: task.TaskID, Kind: kind, Target: target, Command: command})
			if (decision.Outcome == Allow) != (target == b.Endpoint()) {
				t.Fatalf("kind %s target %s decision %+v", kind, target, decision)
			}
		}
	}
}
