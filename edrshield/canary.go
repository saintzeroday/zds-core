package edrshield

import (
	"fmt"
	"sync"
	"time"
)

// CanaryManager manages synthetic canary events for telemetry validation.
type CanaryManager struct {
	mu       sync.RWMutex
	canaries map[string]*canaryRecord // key: canaryID
}

type canaryRecord struct {
	id         string
	tenantID   int64
	assetID    string
	injectedAt time.Time
	confirmed  bool
	confirmedAt time.Time
	ttl        time.Duration
}

// NewCanaryManager creates a new canary tracker.
func NewCanaryManager() *CanaryManager {
	return &CanaryManager{
		canaries: make(map[string]*canaryRecord),
	}
}

// Inject registers a canary event that should be received back within ttl.
func (cm *CanaryManager) Inject(tenantID int64, assetID string, canaryID string, ttl time.Duration) {
	cm.mu.Lock()
	defer cm.mu.Unlock()
	cm.canaries[canaryID] = &canaryRecord{
		id:         canaryID,
		tenantID:   tenantID,
		assetID:    assetID,
		injectedAt: time.Now(),
		ttl:        ttl,
	}
}

// Confirm marks a canary as received.
func (cm *CanaryManager) Confirm(canaryID string) bool {
	cm.mu.Lock()
	defer cm.mu.Unlock()
	c, ok := cm.canaries[canaryID]
	if !ok {
		return false
	}
	c.confirmed = true
	c.confirmedAt = time.Now()
	return true
}

// CheckExpired returns descriptions of canaries that were not confirmed within their TTL.
func (cm *CanaryManager) CheckExpired() []string {
	cm.mu.Lock()
	defer cm.mu.Unlock()

	now := time.Now()
	var expired []string
	for id, c := range cm.canaries {
		if c.confirmed {
			delete(cm.canaries, id)
			continue
		}
		if now.After(c.injectedAt.Add(c.ttl)) {
			expired = append(expired, fmt.Sprintf("canary %s for asset %s expired after %s", c.id, c.assetID, c.ttl))
			delete(cm.canaries, id)
		}
	}
	return expired
}

// PendingCount returns the number of unconfirmed canaries.
func (cm *CanaryManager) PendingCount() int {
	cm.mu.RLock()
	defer cm.mu.RUnlock()
	count := 0
	for _, c := range cm.canaries {
		if !c.confirmed {
			count++
		}
	}
	return count
}
