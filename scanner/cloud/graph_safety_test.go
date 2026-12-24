package cloud

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type graphFixtureTransport func(*http.Request) (*http.Response, error)

func (f graphFixtureTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestGraphSafetyRejectsUserinfoPortAndFragment(t *testing.T) {
	client := NewGraphClient("synthetic-tenant", "client", "synthetic-secret")
	for _, endpoint := range []string{"https://user:password@graph.microsoft.com/v1.0/users", "https://graph.microsoft.com:8443/v1.0/users", "https://graph.microsoft.com/v1.0/users#synthetic-secret"} {
		if err := client.checkEndpoint(endpoint); err == nil || strings.Contains(err.Error(), "synthetic-secret") {
			t.Errorf("unsafe endpoint result: %v", err)
		}
	}
}

func TestGraphSafetyTokenAndAPIRefuseRedirects(t *testing.T) {
	for _, auth := range []bool{false, true} {
		t.Run(fmt.Sprint(auth), func(t *testing.T) {
			client := NewGraphClient("synthetic-tenant", "client", "synthetic-secret")
			client.accessToken = "synthetic-token"
			requests := 0
			client.httpClient.Transport = graphFixtureTransport(func(req *http.Request) (*http.Response, error) {
				requests++
				if requests > 1 {
					t.Error("redirect target received a request")
				}
				return &http.Response{StatusCode: http.StatusTemporaryRedirect, Header: http.Header{"Location": []string{"https://graph.microsoft.com/redirected?synthetic-secret"}}, Body: io.NopCloser(strings.NewReader("synthetic-secret")), Request: req}, nil
			})
			var err error
			if auth {
				err = client.Authenticate()
			} else {
				_, err = client.Get("https://graph.microsoft.com/v1.0/users")
			}
			if err == nil || strings.Contains(err.Error(), "synthetic-secret") {
				t.Fatalf("unsafe redirect error=%v", err)
			}
			if requests != 1 {
				t.Errorf("requests=%d, want 1", requests)
			}
		})
	}
}

func TestGraphSafetyFailedPageDoesNotPublishPartialCollection(t *testing.T) {
	for _, body := range []string{`{}`, `{"value":null}`, `{"value":{}}`, `{"value":[]`, `{"value":[],"@odata.nextLink":8}`} {
		t.Run(body, func(t *testing.T) {
			requests := 0
			var srv *httptest.Server
			srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests++
				if requests == 1 {
					fmt.Fprintf(w, `{"value":[{"id":"partial"}],"@odata.nextLink":%q}`, srv.URL+"/v1.0/users?page=2")
					return
				}
				fmt.Fprint(w, body)
			}))
			defer srv.Close()
			config := &M365Config{Users: []M365User{{ID: "preserved"}}}
			err := collectUsers(newTestGraphClient(t, srv), config)
			if err == nil || len(config.Users) != 1 || config.Users[0].ID != "preserved" {
				t.Fatalf("partial collection published: %+v, %v", config.Users, err)
			}
		})
	}
}

func TestGraphSafetyEmptyPageMayHaveNextLink(t *testing.T) {
	requests := 0
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if requests == 1 {
			fmt.Fprintf(w, `{"value":[],"@odata.nextLink":%q}`, srv.URL+"/v1.0/users?page=2")
			return
		}
		fmt.Fprint(w, `{"value":[{"id":"actual","accountEnabled":true,"userType":"Member"}]}`)
	}))
	defer srv.Close()
	config := &M365Config{}
	if err := collectUsers(newTestGraphClient(t, srv), config); err != nil || len(config.Users) != 1 || config.Users[0].ID != "actual" {
		t.Fatalf("empty intermediate page rejected: %+v, %v", config.Users, err)
	}
}

func TestGraphSafetyResponseBudgets(t *testing.T) {
	client := NewGraphClient("synthetic-tenant", "client", "synthetic-secret")
	client.accessToken = "synthetic-token"
	client.httpClient.Transport = graphFixtureTransport(func(req *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(strings.Repeat("x", maxGraphBodyBytes+1))), Request: req}, nil
	})
	if body, err := client.Get("https://graph.microsoft.com/v1.0/users"); err == nil || body != nil {
		t.Fatalf("oversized body accepted: %d bytes, %v", len(body), err)
	}
	for _, body := range []string{`{}`, `{"access_token":"synthetic-token","expires_in":0,"token_type":"Bearer"}`, `{"access_token":"synthetic-token","expires_in":3600,"token_type":"other"}`, `{"access_token":"synthetic-token","expires_in":3600,"token_type":"Bearer"}`} {
		client.httpClient.Transport = graphFixtureTransport(func(req *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
		})
		err := client.Authenticate()
		valid := strings.Contains(body, `"expires_in":3600,"token_type":"Bearer"`)
		if (err == nil) != valid {
			t.Errorf("token validation error=%v want success=%v", err, valid)
		}
	}
}

func TestGraphSafetyCancellationStopsCollection(t *testing.T) {
	arrived := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { close(arrived); <-r.Context().Done() }))
	defer srv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client := newTestGraphClient(t, srv)
	done := make(chan error, 1)
	go func() { var users []M365User; done <- collectListContext(ctx, client, "users", "users", &users) }()
	select {
	case <-arrived:
	case <-time.After(2 * time.Second):
		t.Fatal("request did not arrive")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("cancellation lost: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("collection did not cancel")
	}
}
