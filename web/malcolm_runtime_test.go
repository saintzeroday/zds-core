package web

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func localMalcolmRuntimeRequest(s *Server, action string) *http.Request {
	form := url.Values{"csrf_token": {s.csrfToken("test-session")}, "binary": {"/bin/sh"}, "args": {"untrusted arguments"}}
	r := httptest.NewRequest("POST", "http://127.0.0.1:8443/malcolm/runtime/"+action, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", "http://127.0.0.1:8443")
	r.RemoteAddr = "127.0.0.1:43210"
	r.AddCookie(&http.Cookie{Name: "zds_web_session", Value: "test-session"})
	return r
}

func waitMalcolmRuntimeJob(t *testing.T, s *Server, request *http.Request) malcolmRuntimeJob {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if job := s.malcolmRuntimeSnapshotFor(request); !job.Active {
			return job
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("runtime job did not finish")
	return malcolmRuntimeJob{}
}

func TestMalcolmRuntimeActionsRequireLocalSession(t *testing.T) {
	s := NewServer(testDB(t), "synthetic-key")
	s.sessions["test-session"] = &webSession{created: time.Now(), tenantID: 1}
	var executed atomic.Int32
	s.malcolmRuntimeRun = func(context.Context, string) error { executed.Add(1); return nil }
	cases := []struct {
		name   string
		change func(*http.Request)
		status int
	}{
		{"remote peer", func(r *http.Request) { r.RemoteAddr = "192.0.2.10:3000" }, 403},
		{"remote host", func(r *http.Request) { r.Host = "attacker.invalid:8443" }, 403},
		{"cross origin", func(r *http.Request) { r.Header.Set("Origin", "https://attacker.invalid") }, 403},
		{"missing origin", func(r *http.Request) { r.Header.Del("Origin") }, 403},
		{"bad csrf", func(r *http.Request) { r.Header.Set("X-CSRF-Token", "bad") }, 403},
		{"API key only", func(r *http.Request) { r.Header.Del("Cookie"); r.Header.Set("X-API-Key", "synthetic-key") }, 403},
		{"expired session", func(r *http.Request) { r.Header.Set("Cookie", "zds_web_session=expired") }, 401},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := localMalcolmRuntimeRequest(s, "start")
			tc.change(r)
			w := httptest.NewRecorder()
			s.Handler().ServeHTTP(w, r)
			if w.Code != tc.status {
				t.Fatalf("denied runtime action returned %d, want %d", w.Code, tc.status)
			}
		})
	}
	if executed.Load() != 0 {
		t.Fatal("denied action invoked the runtime manager")
	}
}

func TestMalcolmRuntimeActionsSerializeAndKeepJobPrivate(t *testing.T) {
	s := NewServer(testDB(t), "synthetic-key")
	s.sessions["test-session"] = &webSession{created: time.Now(), tenantID: 1}
	s.sessions["other-session"] = &webSession{created: time.Now(), tenantID: 2}
	started, release := make(chan string, 1), make(chan struct{})
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
	})
	s.malcolmRuntimeRun = func(ctx context.Context, action string) error {
		started <- action
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	r := localMalcolmRuntimeRequest(s, "check")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != 303 {
		t.Fatalf("runtime request = %d", w.Code)
	}
	select {
	case action := <-started:
		if action != "check" {
			t.Fatal("request fields changed the fixed action")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("runtime action did not start")
	}
	second := httptest.NewRecorder()
	s.Handler().ServeHTTP(second, localMalcolmRuntimeRequest(s, "stop"))
	if second.Code != 409 {
		t.Fatal("concurrent runtime mutations were accepted")
	}
	foreign := localMalcolmRuntimeRequest(s, "check")
	foreign.Header.Set("Cookie", "zds_web_session=other-session")
	if job := s.malcolmRuntimeSnapshotFor(foreign); job.State != "" {
		t.Fatal("runtime job details crossed browser sessions")
	}
	close(release)
	job := waitMalcolmRuntimeJob(t, s, r)
	if job.State != "completed" || !strings.Contains(job.Message, "capture workers are connected") {
		t.Fatalf("unexpected runtime result: %#v", job)
	}
}

func TestMalcolmRuntimeDoesNotExposeSubprocessErrors(t *testing.T) {
	s := NewServer(testDB(t), "synthetic-key")
	s.sessions["test-session"] = &webSession{created: time.Now(), tenantID: 1}
	s.malcolmRuntimeRun = func(context.Context, string) error { return errors.New("SENSITIVE_SUBPROCESS_OUTPUT") }
	r := localMalcolmRuntimeRequest(s, "start")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	job := waitMalcolmRuntimeJob(t, s, r)
	if job.State != "failed" || strings.Contains(job.Message, "SENSITIVE") {
		t.Fatal("subprocess error escaped the fixed dashboard message")
	}
}

func TestMalcolmRuntimeStatusRequiresSessionAndOmitsOtherOwners(t *testing.T) {
	t.Setenv("ZDS_MALCOLM_URL", "")
	s := NewServer(testDB(t), "synthetic-key")
	s.sessions["test-session"] = &webSession{created: time.Now(), tenantID: 1}
	s.malcolmRuntimeJob = malcolmRuntimeJob{Action: "start", State: "completed", Message: "private action result", owner: "other-session"}
	request := httptest.NewRequest("GET", "/malcolm/runtime/status", nil)
	request.Header.Set("X-API-Key", "synthetic-key")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, request)
	if w.Code != 403 {
		t.Fatal("API key alone read personal runtime status")
	}
	request.AddCookie(&http.Cookie{Name: "zds_web_session", Value: "test-session"})
	w = httptest.NewRecorder()
	s.Handler().ServeHTTP(w, request)
	if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || strings.Contains(w.Body.String(), "private") || strings.Contains(w.Body.String(), "other-session") {
		t.Fatal("runtime result crossed browser sessions or was cacheable")
	}
	s.malcolmRuntimeJob.owner = "test-session"
	w = httptest.NewRecorder()
	s.Handler().ServeHTTP(w, request)
	var job malcolmRuntimeJob
	if err := json.Unmarshal(w.Body.Bytes(), &job); err != nil || job.Message != "private action result" || strings.Contains(w.Body.String(), "test-session") {
		t.Fatal("owner could not read a bounded result without exposing session tokens")
	}
}

func TestMalcolmRuntimeManagerPinRejectsChangedOrUnsafeScript(t *testing.T) {
	path := filepath.Join(t.TempDir(), "manage.py")
	contents := []byte("# synthetic trusted manager\n")
	digest := sha256.Sum256(contents)
	expected := hex.EncodeToString(digest[:])
	if err := os.WriteFile(path, contents, 0600); err != nil {
		t.Fatal(err)
	}
	if err := verifyMalcolmScript(path, expected); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("# changed manager\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := verifyMalcolmScript(path, expected); err == nil {
		t.Fatal("changed script accepted")
	}
	if runtime.GOOS != "windows" {
		if err := os.WriteFile(path, contents, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0666); err != nil {
			t.Fatal(err)
		}
		if err := verifyMalcolmScript(path, expected); err == nil {
			t.Fatal("writable script accepted")
		}
		link := filepath.Join(t.TempDir(), "symlink.py")
		if err := os.Symlink(path, link); err != nil {
			t.Fatal(err)
		}
		if err := verifyMalcolmScript(link, expected); err == nil {
			t.Fatal("symlink script accepted")
		}
	}
}
