package edrshield

import (
	"sync"
	"time"
)

// FleetStatus tracks online/offline agents for fleet-wide anomaly detection.
type FleetStatus struct {
	mu     sync.RWMutex
	agents map[string]agentState // key: "tenantID:assetID"
}

type agentState struct {
	online   bool
	lastSeen time.Time
}

// NewFleetStatus creates a new fleet tracker.
func NewFleetStatus() *FleetStatus {
	return &FleetStatus{
		agents: make(map[string]agentState),
	}
}

// UpdateAgent records an agent's online/offline status.
func (f *FleetStatus) UpdateAgent(key string, online bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.agents[key] = agentState{online: online, lastSeen: time.Now()}
}

// OfflinePercent returns the percentage of agents that went offline within the given duration.
func (f *FleetStatus) OfflinePercent(window time.Duration) float64 {
	f.mu.RLock()
	defer f.mu.RUnlock()

	if len(f.agents) == 0 {
		return 0
	}

	cutoff := time.Now().Add(-window)
	offline := 0
	total := 0
	for _, s := range f.agents {
		total++
		if !s.online && s.lastSeen.After(cutoff) {
			offline++
		}
	}

	if total == 0 {
		return 0
	}
	return float64(offline) / float64(total) * 100
}

// RecentOfflineHosts returns keys of agents that went offline within the given duration.
func (f *FleetStatus) RecentOfflineHosts(window time.Duration) []string {
	f.mu.RLock()
	defer f.mu.RUnlock()

	cutoff := time.Now().Add(-window)
	var hosts []string
	for key, s := range f.agents {
		if !s.online && s.lastSeen.After(cutoff) {
			hosts = append(hosts, key)
		}
	}
	return hosts
}

// TotalAgents returns the number of tracked agents.
func (f *FleetStatus) TotalAgents() int {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return len(f.agents)
}
