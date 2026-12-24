package enrichment

import (
	"context"
	"errors"
	"sync"
	"time"
)

// ErrDailyBudgetExhausted is returned by LookupHost when the configured daily
// budget of live Shodan API calls has been spent. Cached lookups never return
// it — the budget guards credits, not cache reads.
var ErrDailyBudgetExhausted = errors.New("shodan daily budget exhausted")

// HostStore is an optional durable cache backend for Shodan host lookups.
// Implementations must be safe for concurrent use. Backing the in-memory LRU
// with a store lets aggressive caching survive process restarts, so the finite
// pool of Shodan credits is not re-spent on domains submitted repeatedly.
type HostStore interface {
	// GetShodanHost returns a cached result for ip. ok is false on a miss.
	// A returned error is treated as a miss by the caller (fail-open to the API
	// is avoided by the daily-budget cap upstream).
	GetShodanHost(ctx context.Context, ip string) (result *ShodanHostResult, ok bool, err error)
	// PutShodanHost stores result for ip with the given TTL. Called best-effort.
	PutShodanHost(ctx context.Context, ip string, result *ShodanHostResult, ttl time.Duration) error
}

// ShodanOption configures a ShodanEnricher. Options are additive: an enricher
// built with no options behaves exactly as the original (no rate limiting, no
// retries, in-memory cache only).
type ShodanOption func(*ShodanEnricher)

// WithRateLimit paces outbound Shodan API calls to at most one per minInterval.
// Shodan's paid API allows ~1 request/second; 1100ms is a safe default.
func WithRateLimit(minInterval time.Duration) ShodanOption {
	return func(e *ShodanEnricher) {
		if minInterval > 0 {
			e.limiter = newMinIntervalLimiter(minInterval)
		}
	}
}

// WithMaxRetries sets how many times a transient failure (HTTP 429 or 5xx, or a
// network error) is retried with exponential backoff before giving up.
func WithMaxRetries(n int) ShodanOption {
	return func(e *ShodanEnricher) {
		if n >= 0 {
			e.maxRetries = n
		}
	}
}

// WithPersistentCache attaches a durable cache backend, checked after the
// in-memory LRU and before any live API call, and written to on every miss.
func WithPersistentCache(s HostStore) ShodanOption {
	return func(e *ShodanEnricher) { e.persistent = s }
}

// WithCacheTTL overrides the cache time-to-live for both cache layers.
func WithCacheTTL(ttl time.Duration) ShodanOption {
	return func(e *ShodanEnricher) {
		if ttl > 0 {
			e.ttl = ttl
		}
	}
}

// WithDailyBudget caps the number of LIVE Shodan API calls per calendar day.
// Cache hits (in-memory or persistent) do not count against it, so a flood of
// repeat lookups for already-cached IPs cannot exhaust the budget. Once spent,
// LookupHost returns ErrDailyBudgetExhausted until the next day.
func WithDailyBudget(perDay int) ShodanOption {
	return func(e *ShodanEnricher) {
		if perDay > 0 {
			e.budget = newDailyBudget(perDay)
		}
	}
}

// dailyBudget is a process-wide counter capping live calls per calendar day.
// In-memory only: it protects a running process and resets on restart, an
// accepted trade-off since only an operator can restart the server.
type dailyBudget struct {
	mu    sync.Mutex
	limit int
	used  int
	day   int
}

func newDailyBudget(limit int) *dailyBudget { return &dailyBudget{limit: limit} }

func (b *dailyBudget) allow() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	d := now.Year()*1000 + now.YearDay()
	if d != b.day {
		b.day = d
		b.used = 0
	}
	if b.used >= b.limit {
		return false
	}
	b.used++
	return true
}

// minIntervalLimiter enforces a minimum wall-clock gap between successive
// operations across all goroutines sharing it. Simpler than a token bucket and
// exactly what a "1 request/second" upstream limit needs.
type minIntervalLimiter struct {
	mu       sync.Mutex
	interval time.Duration
	next     time.Time
}

func newMinIntervalLimiter(interval time.Duration) *minIntervalLimiter {
	return &minIntervalLimiter{interval: interval}
}

// wait blocks until the caller is allowed to proceed, or ctx is cancelled.
func (l *minIntervalLimiter) wait(ctx context.Context) error {
	l.mu.Lock()
	now := time.Now()
	var sleep time.Duration
	if now.Before(l.next) {
		sleep = l.next.Sub(now)
		l.next = l.next.Add(l.interval)
	} else {
		l.next = now.Add(l.interval)
	}
	l.mu.Unlock()

	if sleep <= 0 {
		return nil
	}
	timer := time.NewTimer(sleep)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
