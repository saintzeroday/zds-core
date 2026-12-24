package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/saintzeroday/zds-core/enrichment"
)

// ShodanCache is a durable, store-backed implementation of enrichment.HostStore.
// It persists Shodan host lookups keyed by IP so that repeated domain
// submissions reuse existing results instead of spending finite Shodan credits.
type ShodanCache struct {
	db  *DB
	ttl time.Duration
}

// NewShodanCache returns a persistent Shodan cache backed by db.
func NewShodanCache(db *DB, ttl time.Duration) *ShodanCache {
	if ttl <= 0 {
		ttl = 7 * 24 * time.Hour
	}
	return &ShodanCache{db: db, ttl: ttl}
}

// Compile-time proof it satisfies the enrichment.HostStore contract.
var _ enrichment.HostStore = (*ShodanCache)(nil)

// GetShodanHost returns a non-expired cached result for ip.
func (c *ShodanCache) GetShodanHost(ctx context.Context, ip string) (*enrichment.ShodanHostResult, bool, error) {
	var payload string
	var expires time.Time
	err := c.db.conn.QueryRowContext(ctx,
		`SELECT result_json, expires_at FROM shodan_host_cache WHERE ip = ?`, ip).Scan(&payload, &expires)
	if err == sql.ErrNoRows {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if time.Now().After(expires) {
		return nil, false, nil // stale — treat as a miss
	}
	var res enrichment.ShodanHostResult
	if err := json.Unmarshal([]byte(payload), &res); err != nil {
		return nil, false, err
	}
	return &res, true, nil
}

// PutShodanHost stores result for ip. The provided ttl (from the enricher) wins
// when set; otherwise the cache's default ttl applies.
func (c *ShodanCache) PutShodanHost(ctx context.Context, ip string, result *enrichment.ShodanHostResult, ttl time.Duration) error {
	if ttl <= 0 {
		ttl = c.ttl
	}
	payload, err := json.Marshal(result)
	if err != nil {
		return err
	}
	now := time.Now()
	_, err = c.db.conn.ExecContext(ctx,
		`INSERT INTO shodan_host_cache (ip, result_json, fetched_at, expires_at)
		 VALUES (?, ?, ?, ?)
		 ON CONFLICT(ip) DO UPDATE SET result_json = excluded.result_json,
		   fetched_at = excluded.fetched_at, expires_at = excluded.expires_at`,
		ip, string(payload), now, now.Add(ttl))
	return err
}

// PurgeExpiredShodanCache deletes stale cache rows. Returns rows removed.
func (c *ShodanCache) PurgeExpiredShodanCache(ctx context.Context) (int64, error) {
	res, err := c.db.conn.ExecContext(ctx,
		`DELETE FROM shodan_host_cache WHERE expires_at < ?`, time.Now())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
