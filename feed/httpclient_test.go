package feed

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// recorder captures what a would-be redirect target actually receives.
type recorder struct {
	mu       sync.Mutex
	requests int
	apiKey   string
}

func (r *recorder) handler() http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		r.requests++
		if k := req.Header.Get("apiKey"); k != "" {
			r.apiKey = k
		}
		r.mu.Unlock()
		w.Write([]byte(`{"vulnerabilities":[]}`))
	}
}

func (r *recorder) snapshot(t *testing.T) (int, string) {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.requests, r.apiKey
}

// TestNVDGetDoesNotForwardAPIKeyAcrossRedirect pins the credential-leak fix.
// The apiKey header is a custom header, so Go's redirect logic — which strips
// only Authorization, Www-Authenticate, Cookie and Cookie2 — would copy it to
// whatever host answered the redirect.
func TestNVDGetDoesNotForwardAPIKeyAcrossRedirect(t *testing.T) {
	target := &recorder{}
	targetSrv := httptest.NewServer(target.handler())
	defer targetSrv.Close()

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetSrv.URL+"/rest/json/cves/2.0", http.StatusFound)
	}))
	defer origin.Close()

	// Use different hostnames as well as ports to exercise a cross-host redirect.
	_, err := nvdGet(strings.Replace(origin.URL, "127.0.0.1", "localhost", 1)+"/rest/json/cves/2.0", "synthetic-nvd-test-key")
	if err == nil {
		t.Fatal("nvdGet() followed a redirect silently, want a refused-redirect error")
	}
	if !strings.Contains(err.Error(), "refusing to follow") {
		t.Errorf("nvdGet() error = %v, want a refused-redirect error", err)
	}

	requests, apiKey := target.snapshot(t)
	if requests != 0 {
		t.Errorf("redirect target received %d requests, want 0", requests)
	}
	if apiKey != "" {
		t.Errorf("redirect target received apiKey header %q, want none", apiKey)
	}
}

func TestNVDGetSendsAPIKeyToTheOriginalHost(t *testing.T) {
	var gotKey string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotKey = r.Header.Get("apiKey")
		w.Write([]byte(`{"vulnerabilities":[]}`))
	}))
	defer srv.Close()

	if _, err := nvdGet(srv.URL, "synthetic-nvd-test-key"); err != nil {
		t.Fatalf("nvdGet() error = %v", err)
	}
	if gotKey != "synthetic-nvd-test-key" {
		t.Errorf("origin received apiKey = %q, want synthetic fixture", gotKey)
	}
}

func TestRedirectErrorDoesNotExposeLocation(t *testing.T) {
	response := &http.Response{StatusCode: http.StatusFound, Header: http.Header{}}
	response.Header.Set("Location", "https://example.invalid/?token=synthetic-sensitive-token")
	if err := redirectError("feed", response); strings.Contains(err.Error(), "synthetic-sensitive-token") {
		t.Error("redirect error contains sensitive location")
	}
}

func TestFeedClientRefusesRedirects(t *testing.T) {
	tests := []struct {
		name  string
		fetch func(url string) error
	}{
		{
			name: "blocklist",
			fetch: func(url string) error {
				_, _, err := FetchBlocklist(url, "")
				return err
			},
		},
		{
			name: "rss",
			fetch: func(url string) error {
				_, _, err := fetchRSSFeed(url, "", "test")
				return err
			},
		},
	}

	target := &recorder{}
	targetSrv := httptest.NewServer(target.handler())
	defer targetSrv.Close()

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetSrv.URL+"/feed", http.StatusMovedPermanently)
	}))
	defer origin.Close()

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.fetch(origin.URL + "/feed")
			if err == nil {
				t.Fatalf("%s fetch followed a redirect, want a refused-redirect error", tt.name)
			}
			if !strings.Contains(err.Error(), "refusing to follow") {
				t.Errorf("%s fetch error = %v, want a refused-redirect error", tt.name, err)
			}
		})
	}

	if requests, _ := target.snapshot(t); requests != 0 {
		t.Errorf("redirect target received %d requests, want 0", requests)
	}
}

func TestFeedClientHasTimeoutAndNoRedirects(t *testing.T) {
	if feedClient.Timeout <= 0 {
		t.Errorf("feedClient.Timeout = %v, want a positive timeout", feedClient.Timeout)
	}
	if feedClient.CheckRedirect == nil {
		t.Fatal("feedClient.CheckRedirect = nil, want a redirect refusal")
	}
	if err := feedClient.CheckRedirect(nil, nil); err != http.ErrUseLastResponse {
		t.Errorf("feedClient.CheckRedirect() = %v, want %v", err, http.ErrUseLastResponse)
	}
}

func TestReadFeedBodyCap(t *testing.T) {
	tests := []struct {
		name    string
		size    int
		wantErr bool
	}{
		{name: "under cap", size: 1024, wantErr: false},
		{name: "at cap", size: maxFeedBodyBytes, wantErr: false},
		{name: "over cap", size: maxFeedBodyBytes + 1, wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			body := strings.NewReader(strings.Repeat("a", tt.size))
			data, err := readFeedBody(body, "test")
			if (err != nil) != tt.wantErr {
				t.Errorf("readFeedBody(%d bytes) error = %v, want error %v", tt.size, err, tt.wantErr)
			}
			if err == nil && len(data) != tt.size {
				t.Errorf("readFeedBody(%d bytes) read %d bytes, want %d", tt.size, len(data), tt.size)
			}
		})
	}
}
