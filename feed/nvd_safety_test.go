package feed

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestNVDPaginationRejectsIncompleteResults(t *testing.T) {
	tests := []struct{ name, body string }{
		{"no progress", `{"resultsPerPage":0,"startIndex":0,"totalResults":1,"vulnerabilities":[]}`},
		{"empty page", `{"resultsPerPage":1,"startIndex":0,"totalResults":1,"vulnerabilities":[]}`},
		{"wrong index", `{"resultsPerPage":0,"startIndex":1,"totalResults":1,"vulnerabilities":[]}`},
		{"negative size", `{"resultsPerPage":-1,"startIndex":0,"totalResults":0,"vulnerabilities":[]}`},
		{"negative total", `{"resultsPerPage":0,"startIndex":0,"totalResults":-1,"vulnerabilities":[]}`},
		{"too many records", fmt.Sprintf(`{"resultsPerPage":1,"startIndex":0,"totalResults":%d,"vulnerabilities":[{"cve":{"id":"CVE-2026-1000"}}]}`, maxNVDSyncRecords+1)},
		{"missing fields", `{}`},
		{"null metadata", `{"resultsPerPage":null,"startIndex":0,"totalResults":0,"vulnerabilities":[]}`},
		{"null records", `{"resultsPerPage":0,"startIndex":0,"totalResults":0,"vulnerabilities":null}`},
		{"extra records", `{"resultsPerPage":0,"startIndex":0,"totalResults":0,"vulnerabilities":[{"cve":{"id":"CVE-2026-1000"}}]}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			requests := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { requests++; fmt.Fprint(w, tt.body) }))
			defer srv.Close()
			got, source, err := fetchNVDPages(context.Background(), srv.URL, "", 0)
			if err == nil || got != nil || source != "" {
				t.Fatalf("got %v, %q, %v; want no partial result and error", got, source, err)
			}
			if requests != 1 {
				t.Fatalf("made %d requests; want one", requests)
			}
		})
	}
}

func TestNVDPaginationPreservesQueryAndFinalShortPage(t *testing.T) {
	var queries []url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		queries = append(queries, q)
		index, _ := strconv.Atoi(q.Get("startIndex"))
		items := []nvdItem{{CVE: nvdCVE{ID: "CVE-2026-1002"}}}
		if index == 0 {
			items = []nvdItem{{CVE: nvdCVE{ID: "CVE-2026-1000"}}, {CVE: nvdCVE{ID: "CVE-2026-1001"}}}
		}
		if r.Header.Get("apiKey") != "synthetic-key" {
			t.Error("missing original-host API key")
		}
		json.NewEncoder(w).Encode(nvdResponse{ResultsPerPage: 2, StartIndex: index, TotalResults: 3, Vulnerabilities: items})
	}))
	defer srv.Close()
	q, _ := url.Parse(buildNVDURL("", "", 7, 0))
	got, source, err := fetchNVDPages(context.Background(), srv.URL+"?"+q.RawQuery, "synthetic-key", 0)
	if err != nil || len(got) != 3 || source != nvdBaseURL {
		t.Fatalf("got %d records, source %q, err %v", len(got), source, err)
	}
	if len(queries) != 2 || queries[1].Get("startIndex") != "2" {
		t.Fatalf("queries=%v", queries)
	}
	for _, key := range []string{"lastModStartDate", "lastModEndDate"} {
		if queries[0].Get(key) == "" || queries[0].Get(key) != queries[1].Get(key) {
			t.Errorf("query window changed: %v", queries)
		}
	}
	if got[2].CVEID != "CVE-2026-1002" {
		t.Fatalf("wrong final record: %v", got[2])
	}
}

func TestNVDPaginationCancelsRateWaitWithoutPartialResults(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		fmt.Fprint(w, `{"resultsPerPage":1,"startIndex":0,"totalResults":2,"vulnerabilities":[{"cve":{"id":"CVE-2026-1000"}}]}`)
	}))
	defer srv.Close()
	done := make(chan error, 1)
	go func() {
		got, source, err := fetchNVDPages(ctx, srv.URL, "", time.Hour)
		if got != nil || source != "" {
			done <- fmt.Errorf("partial result returned")
			return
		}
		done <- err
	}()
	// The request is synchronous, but cancellation must also interrupt the wait
	// after its successful response. A short timer bounds this test independently.
	time.AfterFunc(30*time.Millisecond, cancel)
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("error=%v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancellation did not stop sync")
	}
	if requests > 1 {
		t.Fatalf("continued after cancellation: %d requests", requests)
	}
}

func TestNVDGetContextCancelsRequest(t *testing.T) {
	arrived := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { close(arrived); <-r.Context().Done() }))
	defer srv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := nvdGetContext(ctx, srv.URL, ""); done <- err }()
	select {
	case <-arrived:
	case <-time.After(2 * time.Second):
		t.Fatal("request did not arrive")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("error=%v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("request did not cancel")
	}
}

func TestNVDPaginationPageBudget(t *testing.T) {
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		index, _ := strconv.Atoi(r.URL.Query().Get("startIndex"))
		requests++
		fmt.Fprintf(w, `{"resultsPerPage":1,"startIndex":%d,"totalResults":%d,"vulnerabilities":[{"cve":{"id":"CVE-2026-1000"}}]}`, index, maxNVDSyncPages+1)
	}))
	defer srv.Close()
	got, _, err := fetchNVDPages(context.Background(), srv.URL, "", 0)
	if err == nil || !strings.Contains(err.Error(), "page budget") || got != nil {
		t.Fatalf("got %d records, error=%v", len(got), err)
	}
	if requests != maxNVDSyncPages {
		t.Fatalf("got %d requests, budget=%d", requests, maxNVDSyncPages)
	}
}

func TestNVDBuildURLCannotInjectQuery(t *testing.T) {
	id := "CVE-2026-1000&startIndex=999&apiKey=synthetic"
	endpoint, err := url.Parse(buildNVDURL(id, "", 0, 0))
	if err != nil {
		t.Fatal(err)
	}
	if endpoint.Query().Get("cveId") != id || len(endpoint.Query()) != 1 {
		t.Fatalf("input escaped query field: %v", endpoint.Query())
	}
}

func TestNVDContextCanceledBeforeOfflineRead(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	got, _, err := FetchNVDContext(ctx, "../fixtures/nvd_response.json", "", "", 0)
	if !errors.Is(err, context.Canceled) || got != nil {
		t.Fatalf("got %v, %v", got, err)
	}
}
