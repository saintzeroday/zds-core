package api

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/store"
)

type blocklistFixtureTransport struct{}

func (blocklistFixtureTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.String() != "https://www.spamhaus.org/drop/drop.txt" {
		return nil, fmt.Errorf("unexpected fixture request")
	}
	return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header),
		Body: io.NopCloser(strings.NewReader("127.0.0.1\n::ffff:127.0.0.1\n192.160.0.0/12\n8.8.8.8\ninvalid\n")), Request: r}, nil
}

func TestIOCBlocklist_APIRepeatedImportQuarantine(t *testing.T) {
	previousTransport := http.DefaultTransport
	http.DefaultTransport = blocklistFixtureTransport{}
	t.Cleanup(func() { http.DefaultTransport = previousTransport })
	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	srv := &Server{db: db, jobs: NewJobTracker()}
	for pass := 1; pass <= 2; pass++ {
		job := runBlocklistFixtureJob(t, srv)
		if job.Status != "completed" || !strings.Contains(job.Message, "2 incoming entries quarantined") {
			t.Fatalf("import %d job = %+v, want completed with quarantine count", pass, job)
		}
		iocs, err := db.ListIOCsByType("ip")
		if err != nil {
			t.Fatal(err)
		}
		if len(iocs) != 3 {
			t.Fatalf("import %d stored %d IOCs, want 3", pass, len(iocs))
		}
		for _, ioc := range iocs {
			wantActive := ioc.Value == "8.8.8.8"
			if ioc.Active != wantActive || strings.Contains(ioc.Tags, "quarantined") == wantActive {
				t.Errorf("import %d IOC %s active=%v tags=%q, want active=%v", pass, ioc.Value, ioc.Active, ioc.Tags, wantActive)
			}
		}
	}
}

func TestIOCBlocklist_APIStorageFailure(t *testing.T) {
	previousTransport := http.DefaultTransport
	http.DefaultTransport = blocklistFixtureTransport{}
	t.Cleanup(func() { http.DefaultTransport = previousTransport })
	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
	srv := &Server{db: db, jobs: NewJobTracker()}
	job := runBlocklistFixtureJob(t, srv)
	if job.Status != "failed" || !strings.Contains(job.Error, "3 storage errors") {
		t.Errorf("job = %+v, want failure with 3 storage errors", job)
	}
}

func runBlocklistFixtureJob(t *testing.T, srv *Server) *JobStatus {
	t.Helper()
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/actions/sync/ioc-blocklist", strings.NewReader(`{"source":"spamhaus"}`))
	srv.handleSyncIOCBlocklist(w, r)
	if w.Code != http.StatusAccepted {
		t.Fatalf("handler status = %d, want 202", w.Code)
	}
	var response struct {
		JobID string `json:"job_id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	deadline := time.After(5 * time.Second)
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for {
		job := srv.jobs.Get(response.JobID)
		if job != nil && job.Status != "running" {
			return job
		}
		select {
		case <-deadline:
			t.Fatal("blocklist fixture job did not finish")
		case <-ticker.C:
		}
	}
}
