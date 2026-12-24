package malcolm

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestClientVerifiedTLSReadOnlyContract(t *testing.T) {
	b := fixture(t)
	calls := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Method != "GET" || r.Header.Get("Cookie") != "" || r.Header.Get("X-API-Key") != "" {
			t.Error("request crossed read-only credential boundary")
		}
		u, p, ok := r.BasicAuth()
		if !ok || u != "synthetic" || p != "synthetic-test-password" {
			t.Error("dedicated Malcolm auth missing")
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		switch r.URL.Path {
		case "/mapi/version":
			w.Write([]byte(`{"version":"26.10.0"}`))
		case "/mapi/ready":
			w.Write([]byte(`{"opensearch":true,"pcap_monitor":true,"logstash_lumberjack":true,"logstash_pipelines":true}`))
		case "/mapi/document":
			q := r.URL.Query()
			var f map[string]string
			json.Unmarshal([]byte(q.Get("filter")), &f)
			if f["destination.ip"] != "192.0.2.20" || len(f) != 1 || q.Get("track_total_hits") != "true" || q.Get("limit") != "500" || q.Get("from") != "2026-11-10T00:00:00Z" || q.Get("to") != "2026-11-10T23:00:00Z" {
				t.Error("lookup query differs from upstream API contract")
			}
			w.Write(b)
		default:
			t.Error("unexpected backend path")
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	ca := filepath.Join(t.TempDir(), "test-ca.pem")
	if e := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); e != nil {
		t.Fatal(e)
	}
	t.Setenv("HTTPS_PROXY", "http://192.0.2.99:1")
	c, e := NewClient(Config{URL: server.URL, CAFile: ca, Username: "synthetic", Password: "synthetic-test-password"})
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	s, e := c.Status(context.Background())
	if e != nil || !s.Ready || s.Version != "26.10.0" {
		t.Fatalf("status: %#v %v", s, e)
	}
	got, e := c.Lookup(context.Background(), "192.0.2.20", "destination", "2026-11-10T00:00:00Z", "2026-11-10T23:00:00Z")
	if e != nil || string(got) != string(b) {
		t.Fatalf("lookup: %v", e)
	}
	if calls != 3 {
		t.Fatalf("calls = %d", calls)
	}
	untrusted, e := NewClient(Config{URL: server.URL})
	if e != nil {
		t.Fatal(e)
	}
	defer untrusted.Close()
	if _, e = untrusted.Status(context.Background()); e == nil {
		t.Fatal("untrusted TLS certificate accepted")
	}
}

func TestClientRejectsEndpointsAndInvalidQueries(t *testing.T) {
	for _, endpoint := range []string{"http://127.0.0.1:443", "https://192.0.2.3", "https://localhost", "https://user:secret@127.0.0.1", "https://127.0.0.1/path", "https://127.0.0.1?x=y", "https://127.0.0.1#fragment"} {
		if _, e := NewClient(Config{URL: endpoint}); e == nil {
			t.Fatalf("accepted %s", endpoint)
		}
	}
	c, e := NewClient(Config{URL: "https://127.0.0.1:1"})
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	for _, q := range [][4]string{{"invalid", "source", "a", "b"}, {"192.0.2.1", "either", "2026-11-10T00:00:00Z", "2026-11-10T01:00:00Z"}, {"192.0.2.1", "source", "2026-11-10T00:00:00Z", "2026-11-12T00:00:00Z"}} {
		if _, e := c.Lookup(context.Background(), q[0], q[1], q[2], q[3]); e == nil || strings.Contains(e.Error(), "connection refused") {
			t.Fatal("invalid query reached transport")
		}
	}
}

func TestClientDoesNotFollowRedirectsOrExposeRemoteErrors(t *testing.T) {
	reached := false
	destination := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached = true }))
	defer destination.Close()
	source := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, destination.URL, http.StatusFound) }))
	defer source.Close()
	c, e := NewClient(Config{URL: source.URL})
	if e != nil {
		t.Fatal(e)
	}
	c.http.Transport = source.Client().Transport
	defer c.Close()
	if _, e = c.Status(context.Background()); e == nil || reached {
		t.Fatal("redirect was followed or accepted")
	}
}

func TestRepeatedLookupFetchesFreshPayloadAndValidatesOnce(t *testing.T) {
	valid := fixture(t)
	calls := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Content-Type", "application/json")
		if calls == 1 {
			_, _ = w.Write(valid)
			return
		}
		// The second synthetic poll changes upstream state. Parse's strict
		// validation must see this duplicate key; no stale response is reused.
		_, _ = w.Write([]byte(`{"results":[],"RESULTS":[],"total":{"value":0,"relation":"eq"},"timed_out":false,"shards":{"total":1,"successful":1,"failed":0,"failures":[]}}`))
	}))
	defer server.Close()
	c, err := NewClient(Config{URL: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	c.http.Transport = server.Client().Transport
	defer c.Close()
	for i := 0; i < 2; i++ {
		_, err = c.Lookup(context.Background(), "192.0.2.20", "destination", "2026-11-10T00:00:00Z", "2026-11-10T23:00:00Z")
		if i == 0 && err != nil {
			t.Fatalf("first fresh lookup: %v", err)
		}
		if i == 1 && err == nil {
			t.Fatal("second lookup accepted changed ambiguous response")
		}
	}
	if calls != 2 {
		t.Fatalf("lookup requests = %d, want one network fetch per poll", calls)
	}
}
