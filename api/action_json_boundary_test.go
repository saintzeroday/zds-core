package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestActionBoundaryRejectsAmbiguousRequests(t *testing.T) {
	srv := &Server{}
	handlers := []struct {
		name string
		fn   http.HandlerFunc
	}{
		{"discovery", srv.handleRunDiscovery}, {"port scan", srv.handleRunPortScan},
		{"pipeline", srv.handleRunPipeline}, {"IOC sync", srv.handleSyncIOCBlocklist},
	}
	bodies := []string{
		`{"context":"internal","target":"127.0.0.1","target":"198.51.100.1"}`,
		`{"context":"internal","target":"127.0.0.1","Target":"198.51.100.1"}`,
		`{"context":"internal","target":"127.0.0.1","extra":{"a":1,"a":2}}`,
		`{"context":"internal","target":"127.0.0.1"} {}`,
		"{\"context\":\"internal\",\"target\":\"\xff\"}",
		`{"source":"spamhaus","source":"tor-exit"}`,
	}
	for _, handler := range handlers {
		for _, body := range bodies {
			t.Run(handler.name, func(t *testing.T) {
				req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
				rec := httptest.NewRecorder()
				// An empty server has no job tracker: reaching execution would panic.
				handler.fn(rec, req)
				if rec.Code != http.StatusBadRequest {
					t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
				}
			})
		}
	}
}

func TestActionJSONLegacyCompatibility(t *testing.T) {
	var req scanRequest
	body := `{"Context":"internal","target":"192.0.2.1","ports":"443","extension":true}`
	if err := decodeActionJSONBody(strings.NewReader(body), &req); err != nil {
		t.Fatal(err)
	}
	if req.Context != "internal" || req.Target != "192.0.2.1" || req.Ports != "443" {
		t.Fatalf("request: %+v", req)
	}
}

func TestActionBoundaryRejectsOversizedBody(t *testing.T) {
	srv := &Server{}
	body := `{"context":"internal","target":"127.0.0.1"}` + strings.Repeat(" ", 10<<20)
	rec := httptest.NewRecorder()
	srv.handleRunDiscovery(rec, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status %d", rec.Code)
	}
}

func BenchmarkActionRequestDecode(b *testing.B) {
	body := `{"context":"internal","target":"192.0.2.1","ports":"443"}`
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		var req scanRequest
		if err := decodeActionJSONBody(strings.NewReader(body), &req); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkActionRequestLegacyDecode(b *testing.B) {
	body := `{"context":"internal","target":"192.0.2.1","ports":"443"}`
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		var req scanRequest
		if err := json.NewDecoder(strings.NewReader(body)).Decode(&req); err != nil {
			b.Fatal(err)
		}
	}
}
