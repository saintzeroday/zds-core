package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/agent"
)

func recoveryTestAgent(t *testing.T, server, path string) *Agent {
	t.Helper()
	a := &Agent{cfg: &Config{ServerURL: server, StateFilePath: path, TenantSlug: "synthetic"}, state: &AgentState{AgentID: "synthetic-agent"}, client: NewClient(server, "", false, "", nil), stopCh: make(chan struct{})}
	t.Cleanup(func() {
		if a.outbox != nil {
			a.outbox.close()
		}
	})
	return a
}

func outboxCount(t *testing.T, o *resultOutbox) int {
	t.Helper()
	var n int
	if err := o.conn.QueryRow(`SELECT COUNT(*) FROM reports`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestOutboxLostAcknowledgementSurvivesRestart(t *testing.T) {
	var goodAck atomic.Bool
	var requests atomic.Int32
	var mu sync.Mutex
	ids := map[string]bool{}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/agents/results/v2" {
			t.Errorf("unexpected fallback %s", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		var req agent.ResultSubmission
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
		}
		requests.Add(1)
		mu.Lock()
		ids[req.SubmissionID] = true
		mu.Unlock()
		ack := req.SubmissionID
		if !goodAck.Load() {
			ack = "wrong-ack"
		}
		json.NewEncoder(w).Encode(agent.ResultResponse{Accepted: true, SubmissionID: ack})
	}))
	defer ts.Close()
	path := filepath.Join(t.TempDir(), "state.json")
	a := recoveryTestAgent(t, ts.URL, path)
	if err := a.submitResult("software_inventory", []agent.SoftwareItem{{Name: "synthetic", Version: "1"}}); err != nil {
		t.Fatal(err)
	}
	if outboxCount(t, a.outbox) != 1 {
		t.Fatal("unbound ack removed retained report")
	}
	a.outbox.close()
	b := recoveryTestAgent(t, ts.URL, path)
	goodAck.Store(true)
	if err := b.flushOutbox(); err != nil {
		t.Fatal(err)
	}
	if outboxCount(t, b.outbox) != 0 || requests.Load() != 2 {
		t.Fatal("restart did not retry exactly retained report")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(ids) != 1 {
		t.Fatal("retry changed submission identity")
	}
}

func TestOutboxOldServerDoesNotFallbackOrRedirect(t *testing.T) {
	for _, redirect := range []bool{false, true} {
		t.Run(fmt.Sprint(redirect), func(t *testing.T) {
			var legacy, external atomic.Int32
			target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { external.Add(1); w.WriteHeader(200) }))
			defer target.Close()
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/api/v1/agents/results" {
					legacy.Add(1)
				}
				if redirect {
					http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
				} else {
					http.NotFound(w, r)
				}
			}))
			defer ts.Close()
			a := recoveryTestAgent(t, ts.URL, filepath.Join(t.TempDir(), "state.json"))
			if err := a.submitResult("system_info", agent.SystemInfo{}); err != nil {
				t.Fatal(err)
			}
			if outboxCount(t, a.outbox) != 1 || legacy.Load() != 0 || external.Load() != 0 {
				t.Fatal("old server/redirect lost data or received fallback credentials")
			}
		})
	}
}

func TestOutboxPinsDestinationAndAgentIdentity(t *testing.T) {
	path := filepath.Join(t.TempDir(), "outbox.db")
	o, err := openResultOutbox(path, "https://fixture.invalid", "agent-a", "tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	if err := o.enqueue("collection", "", []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	o.close()
	for _, pin := range [][3]string{{"https://other.invalid", "agent-a", "tenant-a"}, {"https://fixture.invalid", "agent-b", "tenant-a"}, {"https://fixture.invalid", "agent-a", "tenant-b"}} {
		if o, err := openResultOutbox(path, pin[0], pin[1], pin[2]); err == nil {
			o.close()
			t.Fatal("retained report rebound to another identity")
		}
	}
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("recovery data permissions: %v %v", info, err)
		}
	}
}

func TestOutboxQuotasReserveRunningTaskAndPreservePending(t *testing.T) {
	o, err := openResultOutbox(filepath.Join(t.TempDir(), "outbox.db"), "https://fixture.invalid", "agent", "tenant")
	if err != nil {
		t.Fatal(err)
	}
	defer o.close()
	for i := 0; i < 6; i++ {
		ok, err := o.beginTask(agent.AgentTask{TaskID: fmt.Sprint(i), Command: "no_execution"})
		if err != nil || !ok {
			t.Fatalf("reservation %d: %v %v", i, ok, err)
		}
	}
	if _, err := o.beginTask(agent.AgentTask{TaskID: "seventh", Command: "no_execution"}); !errors.Is(err, errOutboxFull) {
		t.Fatalf("unbounded task reservations: %v", err)
	}
	if err := o.enqueue("collection", "", make([]byte, 5<<20)); !errors.Is(err, errOutboxFull) {
		t.Fatalf("collection displaced task reservation: %v", err)
	}
	if err := o.finishTask("0", []byte(`{"status":"completed"}`)); err != nil {
		t.Fatal(err)
	}
	if outboxCount(t, o) != 1 {
		t.Fatal("reserved task result not retained")
	}
	if ok, err := o.beginTask(agent.AgentTask{TaskID: "0", Command: "no_execution"}); err != nil || ok {
		t.Fatalf("finished task admitted again: %v %v", ok, err)
	}
}

func TestOutboxCountAndJournalBounds(t *testing.T) {
	for _, journal := range []bool{false, true} {
		t.Run(fmt.Sprint(journal), func(t *testing.T) {
			o, err := openResultOutbox(filepath.Join(t.TempDir(), "outbox.db"), "https://fixture.invalid", "agent", "tenant")
			if err != nil {
				t.Fatal(err)
			}
			defer o.close()
			if journal {
				tx, err := o.conn.Begin()
				if err != nil {
					t.Fatal(err)
				}
				for i := 0; i < maxOutboxTaskRecords; i++ {
					if _, err := tx.Exec(`INSERT INTO task_attempts(task_id,request_hash,state) VALUES(?,'synthetic','finished')`, fmt.Sprint(i)); err != nil {
						t.Fatal(err)
					}
				}
				if err := tx.Commit(); err != nil {
					t.Fatal(err)
				}
				if _, err := o.beginTask(agent.AgentTask{TaskID: "new", Command: "no_execution"}); !errors.Is(err, errOutboxFull) {
					t.Fatalf("journal exceeded bound: %v", err)
				}
			} else {
				for i := 0; i < maxOutboxEntries; i++ {
					if err := o.enqueue("collection", "", []byte(`{}`)); err != nil {
						t.Fatal(err)
					}
				}
				if err := o.enqueue("collection", "", []byte(`{}`)); !errors.Is(err, errOutboxFull) {
					t.Fatalf("queue exceeded count bound: %v", err)
				}
				if outboxCount(t, o) != maxOutboxEntries {
					t.Fatal("quota failure discarded pending reports")
				}
			}
		})
	}
}

func TestOutboxCancellationRetainsReports(t *testing.T) {
	started := make(chan struct{}, 1)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		started <- struct{}{}
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
	}))
	defer ts.Close()
	a := recoveryTestAgent(t, ts.URL, filepath.Join(t.TempDir(), "state.json"))
	done := make(chan error, 1)
	go func() { done <- a.submitResult("system_info", agent.SystemInfo{}) }()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("retry request not started")
	}
	close(a.stopCh)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("stop did not cancel network retry")
	}
	if outboxCount(t, a.outbox) != 1 {
		t.Fatal("cancellation discarded report")
	}
}

func TestTaskAttemptSurvivesRestartWithoutReexecution(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("synthetic POSIX shell fixture")
	}
	ts := httptest.NewServer(http.NotFoundHandler())
	defer ts.Close()
	root := t.TempDir()
	path := filepath.Join(root, "state.json")
	marker := filepath.Join(root, "marker")
	task := agent.AgentTask{TaskID: "synthetic-once", Command: "run_command", Params: "printf x >> '" + strings.ReplaceAll(marker, "'", "'\\''") + "'"}
	a := recoveryTestAgent(t, ts.URL, path)
	a.executeTask(task)
	if outboxCount(t, a.outbox) != 1 {
		t.Fatal("failed delivery not retained")
	}
	a.outbox.close()
	b := recoveryTestAgent(t, ts.URL, path)
	b.executeTask(task)
	content, err := os.ReadFile(marker)
	if err != nil || string(content) != "x" {
		t.Fatalf("command re-executed after restart: %q %v", content, err)
	}
	if outboxCount(t, b.outbox) != 1 {
		t.Fatal("duplicate delivery discarded or duplicated retained result")
	}
}

func TestShellOutputAndCancellationAreBounded(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("synthetic POSIX shell fixture")
	}
	out, code, err := runShell("yes x | head -c 2097152")
	if err != nil || code != 0 || len(out) > (1<<20)+100 || !strings.Contains(out, "output truncated") {
		t.Fatalf("unbounded/incorrect output: bytes=%d code=%d err=%v", len(out), code, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := runShellContext(ctx, "printf never"); err == nil {
		t.Fatal("canceled command ran")
	}
}

func TestConcurrentOutboxTaskAdmissionIsExclusive(t *testing.T) {
	path := filepath.Join(t.TempDir(), "outbox.db")
	a, err := openResultOutbox(path, "https://fixture.invalid", "agent", "tenant")
	if err != nil {
		t.Fatal(err)
	}
	defer a.close()
	b, err := openResultOutbox(path, "https://fixture.invalid", "agent", "tenant")
	if err != nil {
		t.Fatal(err)
	}
	defer b.close()
	var admitted atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			o := a
			if i%2 == 1 {
				o = b
			}
			ok, err := o.beginTask(agent.AgentTask{TaskID: "same", Command: "no_execution"})
			if err != nil {
				t.Error(err)
			}
			if ok {
				admitted.Add(1)
			}
		}(i)
	}
	wg.Wait()
	if admitted.Load() != 1 {
		t.Fatalf("admitted %d copies of one task", admitted.Load())
	}
}

func TestShellCancellationCleansOrdinaryChildProcesses(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("qualified process-group fixture")
	}
	marker := filepath.Join(t.TempDir(), "child-marker")
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	command := "(sleep 1; printf escaped > '" + strings.ReplaceAll(marker, "'", "'\\''") + "') & wait"
	if _, _, err := runShellContext(ctx, command); err == nil {
		t.Fatal("deadline did not stop shell")
	}
	time.Sleep(1200 * time.Millisecond)
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("ordinary child survived cancellation: %v", err)
	}
}

func TestOutboxFIFOAndFirstSendDestinationPin(t *testing.T) {
	o, err := openResultOutbox(filepath.Join(t.TempDir(), "outbox.db"), "https://fixture.invalid", "agent", "tenant")
	if err != nil {
		t.Fatal(err)
	}
	defer o.close()
	for _, body := range []string{`{"order":1}`, `{"order":2}`} {
		if err := o.enqueue("collection", "", []byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	first, err := o.next(context.Background())
	if err != nil || string(first.body) != `{"order":1}` {
		t.Fatalf("queue reordered observations: %+v %v", first, err)
	}
	a := recoveryTestAgent(t, "https://fixture.invalid", filepath.Join(t.TempDir(), "state.json"))
	a.client = NewClient("https://different.invalid", "", false, "", nil)
	if _, err := a.ensureOutbox(); err == nil {
		t.Fatal("first retry admitted a different actual destination")
	}
}
