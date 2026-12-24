package modelrouter

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestProviderHTTPBoundaryRefusesRedirectAndOversize(t *testing.T) {
	var destinationCalls atomic.Int32
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { destinationCalls.Add(1) }))
	defer destination.Close()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, destination.URL, http.StatusTemporaryRedirect)
			return
		}
		fmt.Fprint(w, strings.Repeat("x", (8<<20)+1))
	}))
	defer server.Close()
	client := boundedProviderHTTPClient()
	response, err := client.Post(server.URL+"/redirect", "application/json", strings.NewReader(`{"synthetic":"prompt"}`))
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != 307 || destinationCalls.Load() != 0 {
		t.Fatal("provider redirect replayed request")
	}
	if response, err := client.Get(server.URL + "/large"); err == nil {
		response.Body.Close()
		t.Fatal("oversize provider body accepted")
	}
}
