package enrichment

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// stubHostStore is an in-memory HostStore for tests.
type stubHostStore struct {
	mu     sync.Mutex
	data   map[string]*ShodanHostResult
	gets   int
	puts   int
	getErr error
}

func newStubHostStore() *stubHostStore {
	return &stubHostStore{data: make(map[string]*ShodanHostResult)}
}

func (s *stubHostStore) GetShodanHost(_ context.Context, ip string) (*ShodanHostResult, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gets++
	if s.getErr != nil {
		return nil, false, s.getErr
	}
	r, ok := s.data[ip]
	return r, ok, nil
}

func (s *stubHostStore) PutShodanHost(_ context.Context, ip string, r *ShodanHostResult, _ time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.puts++
	s.data[ip] = r
	return nil
}

func TestShodanEnricher_PersistentCache(t *testing.T) {
	var apiCalls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&apiCalls, 1)
		w.Write(shodanFixture())
	}))
	defer srv.Close()

	store := newStubHostStore()

	tests := []struct {
		name         string
		primeStore   bool
		wantAPICalls int32
		wantGets     int
	}{
		{name: "cold miss hits api and persists", primeStore: false, wantAPICalls: 1, wantGets: 1},
		{name: "warm store serves without api", primeStore: true, wantAPICalls: 0, wantGets: 1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			atomic.StoreInt32(&apiCalls, 0)
			store = newStubHostStore()
			if tt.primeStore {
				store.data["203.0.113.50"] = &ShodanHostResult{IP: "203.0.113.50", Ports: []int{22}}
			}

			enricher, err := NewShodanEnricher(map[string]string{
				"api_key":  "test-key",
				"base_url": srv.URL,
			}, WithPersistentCache(store))
			if err != nil {
				t.Fatalf("NewShodanEnricher() error: %v", err)
			}

			if _, err := enricher.LookupHost(context.Background(), "203.0.113.50"); err != nil {
				t.Fatalf("LookupHost() error: %v", err)
			}

			if got := atomic.LoadInt32(&apiCalls); got != tt.wantAPICalls {
				t.Errorf("apiCalls = %d, want %d", got, tt.wantAPICalls)
			}
			if store.gets != tt.wantGets {
				t.Errorf("store.gets = %d, want %d", store.gets, tt.wantGets)
			}
			if !tt.primeStore && store.puts != 1 {
				t.Errorf("store.puts = %d, want 1 (cold lookup should persist)", store.puts)
			}
		})
	}
}

func TestShodanEnricher_BackoffOnTransient(t *testing.T) {
	tests := []struct {
		name       string
		statuses   []int // status returned on attempt 1, 2, 3...
		maxRetries int
		wantCalls  int32
		wantErr    bool
	}{
		{name: "429 then success", statuses: []int{http.StatusTooManyRequests, http.StatusOK}, maxRetries: 2, wantCalls: 2, wantErr: false},
		{name: "500 then success", statuses: []int{http.StatusInternalServerError, http.StatusOK}, maxRetries: 2, wantCalls: 2, wantErr: false},
		{name: "exhausts retries", statuses: []int{http.StatusTooManyRequests, http.StatusTooManyRequests, http.StatusTooManyRequests}, maxRetries: 2, wantCalls: 3, wantErr: true},
		{name: "403 not retried", statuses: []int{http.StatusForbidden}, maxRetries: 3, wantCalls: 1, wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var calls int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				n := atomic.AddInt32(&calls, 1)
				idx := int(n) - 1
				if idx >= len(tt.statuses) {
					idx = len(tt.statuses) - 1
				}
				status := tt.statuses[idx]
				if status == http.StatusOK {
					w.Write(shodanFixture())
					return
				}
				w.WriteHeader(status)
				w.Write([]byte(`{"error":"x"}`))
			}))
			defer srv.Close()

			enricher, err := NewShodanEnricher(map[string]string{
				"api_key":  "test-key",
				"base_url": srv.URL,
			}, WithMaxRetries(tt.maxRetries))
			if err != nil {
				t.Fatalf("NewShodanEnricher() error: %v", err)
			}
			// Shrink backoff so the test is fast: use a tiny rate limiter interval only.
			_, err = enricher.LookupHost(context.Background(), "203.0.113.50")

			if gotErr := err != nil; gotErr != tt.wantErr {
				t.Errorf("LookupHost() err = %v, wantErr %v", err, tt.wantErr)
			}
			if got := atomic.LoadInt32(&calls); got != tt.wantCalls {
				t.Errorf("calls = %d, want %d", got, tt.wantCalls)
			}
		})
	}
}

func TestShodanEnricher_DailyBudget(t *testing.T) {
	var apiCalls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&apiCalls, 1)
		w.Write(shodanFixture())
	}))
	defer srv.Close()

	enricher, err := NewShodanEnricher(map[string]string{
		"api_key":  "test-key",
		"base_url": srv.URL,
	}, WithDailyBudget(1))
	if err != nil {
		t.Fatalf("NewShodanEnricher() error: %v", err)
	}

	// First distinct IP: live call, allowed by the budget.
	if _, err := enricher.LookupHost(context.Background(), "203.0.113.10"); err != nil {
		t.Fatalf("first LookupHost() error: %v", err)
	}
	// Second distinct IP: budget spent → sentinel error, no API call.
	if _, err := enricher.LookupHost(context.Background(), "203.0.113.11"); err != ErrDailyBudgetExhausted {
		t.Errorf("second LookupHost() error = %v, want ErrDailyBudgetExhausted", err)
	}
	// Re-looking up the FIRST IP is a cache hit — must succeed and NOT be blocked
	// by the exhausted budget (cache hits are exempt).
	if _, err := enricher.LookupHost(context.Background(), "203.0.113.10"); err != nil {
		t.Errorf("cached LookupHost() error = %v, want nil (cache hits exempt from budget)", err)
	}
	if got := atomic.LoadInt32(&apiCalls); got != 1 {
		t.Errorf("apiCalls = %d, want 1 (only the first IP hit the API)", got)
	}
}

func TestMinIntervalLimiter(t *testing.T) {
	l := newMinIntervalLimiter(50 * time.Millisecond)
	start := time.Now()
	for i := 0; i < 3; i++ {
		if err := l.wait(context.Background()); err != nil {
			t.Fatalf("wait() error: %v", err)
		}
	}
	// First call is immediate; next two are spaced ~50ms each → ≥100ms total.
	if elapsed := time.Since(start); elapsed < 90*time.Millisecond {
		t.Errorf("3 spaced calls took %v, want >= ~100ms", elapsed)
	}

	// A cancelled context aborts the wait rather than blocking.
	l2 := newMinIntervalLimiter(time.Hour)
	_ = l2.wait(context.Background()) // consume the free first slot
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := l2.wait(ctx); err == nil {
		t.Error("wait() with cancelled context = nil, want context error")
	}
}
