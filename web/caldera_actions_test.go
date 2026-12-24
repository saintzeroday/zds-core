package web

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func localCalderaRequest(s *Server, action string, values url.Values) *http.Request {
	values.Set("csrf_token", s.csrfToken("test-session"))
	r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8443/caldera/"+action, strings.NewReader(values.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", "http://127.0.0.1:8443")
	r.RemoteAddr = "127.0.0.1:45123"
	r.AddCookie(&http.Cookie{Name: "zds_web_session", Value: "test-session"})
	return r
}

func TestCalderaActionsRequireLocalSessionAndApproval(t *testing.T) {
	s := NewServer(testDB(t), "test-key")
	s.sessions["test-session"] = &webSession{created: time.Now(), tenantID: 1}
	cases := []struct {
		name   string
		change func(*http.Request)
	}{
		{"remote", func(r *http.Request) { r.RemoteAddr = "192.0.2.8:1234" }},
		{"bad origin", func(r *http.Request) { r.Header.Set("Origin", "http://attacker.invalid") }},
		{"missing origin", func(r *http.Request) { r.Header.Del("Origin") }},
		{"bad host", func(r *http.Request) { r.Host = "attacker.invalid:8443" }},
		{"missing csrf", func(r *http.Request) { r.Body = ioNopString("approve=yes") }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := localCalderaRequest(s, "run", url.Values{"approve": {"yes"}})
			tc.change(r)
			w := httptest.NewRecorder()
			s.Handler().ServeHTTP(w, r)
			if w.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want 403", w.Code)
			}
		})
	}
	r := localCalderaRequest(s, "run", url.Values{})
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("missing approval status = %d", w.Code)
	}
	if s.calderaSnapshot().Active {
		t.Fatal("denied request started a job")
	}
	s.calderaJob = calderaJob{State: "completed", Output: "private evidence path", owner: "other-session"}
	if got := s.calderaSnapshotFor(r); got.Output != "" {
		t.Fatal("job output crossed browser sessions")
	}
}

func ioNopString(value string) io.ReadCloser { return io.NopCloser(strings.NewReader(value)) }

func TestCalderaApprovedLabLive(t *testing.T) {
	if os.Getenv("ZDS_TEST_CALDERA_ACTION") != "1" {
		t.Skip("requires isolated local CALDERA images")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(home, "projects", "zds-caldera", "artifacts", "macos-arm64", "zds-caldera")
	root := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(root, "config"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(root, "state"))
	if output, err := exec.Command(binary, "lab", "init", "--enable-research-policy").CombinedOutput(); err != nil {
		t.Fatalf("init failed: %v %s", err, output)
	}
	defer exec.Command(binary, "lab", "stop").Run()
	s := NewServer(testDB(t), "test-key")
	s.sessions["test-session"] = &webSession{created: time.Now(), tenantID: 1}
	r := localCalderaRequest(s, "run", url.Values{"approve": {"yes"}})
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("run response = %d", w.Code)
	}
	deadline := time.Now().Add(120 * time.Second)
	for time.Now().Before(deadline) {
		job := s.calderaSnapshot()
		if !job.Active {
			if job.State != "completed" || !strings.Contains(job.Output, "cleanup verified: True") || len(job.Results) != 2 {
				t.Fatalf("lab failed: %#v", job)
			}
			matches, err := filepath.Glob(filepath.Join(root, "state", "zds-caldera", "research-evidence", "*.json"))
			if err != nil || len(matches) != 1 {
				t.Fatal("expected one local evidence record")
			}
			if output, err := exec.Command(binary, "evidence", "verify", matches[0]).CombinedOutput(); err != nil {
				t.Fatalf("evidence verification failed: %v %s", err, output)
			}
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatal("lab did not finish")
}
