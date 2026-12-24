package cloud

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// newTestGraphClient returns a GraphClient pointed at a TLS test server, with
// the host pin moved to that server so collectors can be exercised end to end.
func newTestGraphClient(t *testing.T, srv *httptest.Server) *GraphClient {
	t.Helper()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parsing test server url: %v", err)
	}
	client := srv.Client()
	client.Timeout = 5 * time.Second
	return &GraphClient{
		httpClient:  client,
		baseURL:     srv.URL + "/v1.0/",
		allowedHost: u.Host,
		accessToken: "test-token",
		tokenExpiry: time.Now().Add(time.Hour),
	}
}

func TestGraphClientGetHostPin(t *testing.T) {
	tests := []struct {
		name     string
		endpoint string
		wantErr  bool
	}{
		{name: "graph host allowed", endpoint: "https://graph.microsoft.com/v1.0/users", wantErr: false},
		{name: "graph host case insensitive", endpoint: "https://GRAPH.microsoft.com/v1.0/users", wantErr: false},
		{name: "foreign host rejected", endpoint: "https://evil.example.com/v1.0/users", wantErr: true},
		{name: "graph host as subdomain suffix rejected", endpoint: "https://graph.microsoft.com.evil.example.com/v1.0/users", wantErr: true},
		{name: "userinfo host confusion rejected", endpoint: "https://graph.microsoft.com@evil.example.com/v1.0/users", wantErr: true},
		{name: "plaintext rejected", endpoint: "http://graph.microsoft.com/v1.0/users", wantErr: true},
		{name: "relative path rejected", endpoint: "/v1.0/users", wantErr: true},
	}

	c := NewGraphClient("tenant", "client", "secret")
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := c.checkEndpoint(tt.endpoint)
			if (err != nil) != tt.wantErr {
				t.Errorf("checkEndpoint(%q) error = %v, want error %v", tt.endpoint, err, tt.wantErr)
			}
		})
	}
}

func TestGraphClientGetDoesNotSendTokenToForeignHost(t *testing.T) {
	var gotAuth string
	requests := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		gotAuth = r.Header.Get("Authorization")
		w.Write([]byte(`{"value":[]}`))
	}))
	defer srv.Close()

	c := NewGraphClient("tenant", "client", "secret")
	c.accessToken = "super-secret-token"

	// A hostile @odata.nextLink pointing off the Graph host must never be
	// fetched, because the request would carry the tenant bearer token.
	if _, err := c.Get(srv.URL + "/v1.0/users"); err == nil {
		t.Error("Get(foreign host) returned no error, want a host pin rejection")
	}
	if requests != 0 {
		t.Errorf("foreign host received %d requests, want 0", requests)
	}
	if gotAuth != "" {
		t.Errorf("foreign host received Authorization header %q, want none", gotAuth)
	}
}

func TestCollectUsersFollowsNextLink(t *testing.T) {
	var srv *httptest.Server
	page := 0
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token" {
			t.Errorf("Authorization = %q, want %q", r.Header.Get("Authorization"), "Bearer test-token")
		}
		page++
		switch page {
		case 1:
			fmt.Fprintf(w, `{"value":[{"id":"1","accountEnabled":true,"userType":"Member"},{"id":"2","accountEnabled":true,"userType":"Member"}],"@odata.nextLink":%q}`, srv.URL+"/v1.0/users?$skiptoken=p2")
		case 2:
			fmt.Fprintf(w, `{"value":[{"id":"3","accountEnabled":true,"userType":"Member"}],"@odata.nextLink":%q}`, srv.URL+"/v1.0/users?$skiptoken=p3")
		default:
			fmt.Fprint(w, `{"value":[{"id":"4","accountEnabled":true,"userType":"Member"}]}`)
		}
	}))
	defer srv.Close()

	client := newTestGraphClient(t, srv)
	config := &M365Config{}
	if err := collectUsers(client, config); err != nil {
		t.Fatalf("collectUsers() error = %v", err)
	}

	if len(config.Users) != 4 {
		t.Errorf("collectUsers() collected %d users, want 4", len(config.Users))
	}
	wantIDs := []string{"1", "2", "3", "4"}
	for i, want := range wantIDs {
		if i >= len(config.Users) {
			break
		}
		if config.Users[i].ID != want {
			t.Errorf("Users[%d].ID = %q, want %q", i, config.Users[i].ID, want)
		}
	}
	if page != 3 {
		t.Errorf("server served %d pages, want 3", page)
	}
}

func TestCollectListRejectsForeignNextLink(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"value":[{"id":"1","accountEnabled":true,"userType":"Member"}],"@odata.nextLink":"https://evil.example.com/v1.0/users"}`)
	}))
	defer srv.Close()

	client := newTestGraphClient(t, srv)
	config := &M365Config{}
	err := collectUsers(client, config)
	if err == nil {
		t.Fatal("collectUsers() with a foreign nextLink returned no error, want a host pin rejection")
	}
	if !strings.Contains(err.Error(), "approved HTTPS authority") {
		t.Errorf("collectUsers() error = %v, want a bounded endpoint rejection", err)
	}
}

func TestCollectListFollowsNextLink(t *testing.T) {
	var srv *httptest.Server
	page := 0
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		page++
		if page == 1 {
			fmt.Fprintf(w, `{"value":[{"id":"r1","name":"benign","state":"Enabled"}],"@odata.nextLink":%q}`,
				srv.URL+"/v1.0/synthetic/rules?$skiptoken=p2")
			return
		}
		fmt.Fprint(w, `{"value":[{"id":"r2","name":"bypass spam","state":"Enabled","bypassSpamFilter":true}]}`)
	}))
	defer srv.Close()

	client := newTestGraphClient(t, srv)
	config := &M365Config{}
	if err := collectList(client, "synthetic/rules", "synthetic rules", &config.MailFlowRules); err != nil {
		t.Fatalf("collectList() error = %v", err)
	}

	if len(config.MailFlowRules) != 2 {
		t.Fatalf("collectList() collected %d rules, want 2", len(config.MailFlowRules))
	}
	// The offending rule is on page 2 — the exact case that was invisible.
	if !config.MailFlowRules[1].BypassSpamFilter {
		t.Errorf("MailFlowRules[1].BypassSpamFilter = %v, want true", config.MailFlowRules[1].BypassSpamFilter)
	}
}

func TestCollectListStopsAtPageCap(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"value":[{"id":"1","accountEnabled":true,"userType":"Member"}],"@odata.nextLink":%q}`, srv.URL+"/v1.0/users?$skiptoken=loop")
	}))
	defer srv.Close()

	client := newTestGraphClient(t, srv)
	config := &M365Config{}
	err := collectUsers(client, config)
	if err == nil {
		t.Fatal("collectUsers() against an endless nextLink loop returned no error, want a page cap error")
	}
	if !strings.Contains(err.Error(), "pages") {
		t.Errorf("collectUsers() error = %v, want a page cap error", err)
	}
}
