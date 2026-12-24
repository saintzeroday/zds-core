// Package edrshield detects tampering with EDR agents themselves — the
// "who watches the watcher" layer. Detector (this file) is the engine:
// callers feed normalized ShieldEvents via RecordEvent, which updates
// per-agent baselines and runs all 12 detection rules, returning ShieldAlerts
// for threats like BYOVD driver loads, EDR process kills, telemetry silencing,
// ETW/WFP/callback tampering, agent downgrades, and fleet-wide outages. State
// is kept in-memory and keyed by "tenantID:assetID" for multi-tenant isolation
// (see assetKey). Supporting pieces: baseline.go (EMA event-rate baselines and
// BaselineDeviation), canary.go (synthetic telemetry round-trip checks),
// fleet.go (fleet-wide offline tracking), and loldrivers.go (loads the
// loldrivers.io vulnerable-driver feed used by the BYOVD rule). If a rule
// behaves oddly, the rule functions (detect*) and the rules slice in
// NewDetector are the place to look; gap/rate logic depends on baselines
// having enough observations first.
package edrshield

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

// detectionRule defines a rule that evaluates an event against buffered history.
type detectionRule struct {
	name   string
	detect func(d *Detector, evt *ShieldEvent) *ShieldAlert
}

// Detector is the EDR Shield detection engine. It maintains in-memory baselines
// and event buffers for real-time EDR tampering detection.
//
// Map keys use "tenantID:assetID" format to ensure multi-tenant isolation.
type Detector struct {
	mu         sync.RWMutex
	rules      []detectionRule
	baselines  map[string]*AgentBaseline // key: tenantID:assetID
	events     map[string][]*ShieldEvent // key: tenantID:assetID
	alerts     []*ShieldAlert
	lolDrivers map[string]*LOLDriver // key: sha256 hash
	fleet      *FleetStatus
	canary     *CanaryManager
}

// NewDetector creates a detector with all 12 detection rules.
func NewDetector() *Detector {
	d := &Detector{
		baselines:  make(map[string]*AgentBaseline),
		events:     make(map[string][]*ShieldEvent),
		lolDrivers: make(map[string]*LOLDriver),
		fleet:      NewFleetStatus(),
		canary:     NewCanaryManager(),
	}

	d.rules = []detectionRule{
		{name: ThreatBYOVDLoad, detect: detectBYOVDLoad},
		{name: ThreatEDRProcessKill, detect: detectEDRProcessKill},
		{name: ThreatEDRSilencing, detect: detectEDRSilencing},
		{name: ThreatTelemetryGap, detect: detectTelemetryGap},
		{name: ThreatCallbackTampering, detect: detectCallbackTampering},
		{name: ThreatWFPFilterTampering, detect: detectWFPFilterTampering},
		{name: ThreatETWTampering, detect: detectETWTampering},
		{name: ThreatFleetEDROutage, detect: detectFleetEDROutage},
		{name: ThreatCanaryViolation, detect: detectCanaryViolation},
		{name: ThreatAgentDowngrade, detect: detectAgentDowngrade},
		{name: ThreatMiniFilterDetach, detect: detectMiniFilterDetach},
		{name: ThreatDriverExploitChain, detect: detectDriverExploitChain},
	}

	return d
}

// LoadLOLDrivers adds vulnerable driver hashes to the detection database.
func (d *Detector) LoadLOLDrivers(drivers []LOLDriver) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for i := range drivers {
		d.lolDrivers[drivers[i].SHA256] = &drivers[i]
	}
}

// LOLDriverCount returns the number of loaded vulnerable driver hashes.
func (d *Detector) LOLDriverCount() int {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return len(d.lolDrivers)
}

// Fleet returns the fleet status tracker.
func (d *Detector) Fleet() *FleetStatus {
	return d.fleet
}

// Canary returns the canary manager.
func (d *Detector) Canary() *CanaryManager {
	return d.canary
}

// RecordEvent ingests an event, updates baselines, runs detection rules,
// and returns alerts if threats are detected (nil otherwise).
func (d *Detector) RecordEvent(evt *ShieldEvent) []*ShieldAlert {
	d.mu.Lock()
	defer d.mu.Unlock()

	if evt.Timestamp.IsZero() {
		evt.Timestamp = time.Now()
	}

	key := assetKey(evt.TenantID, evt.AssetID)

	// Buffer the event.
	d.events[key] = append(d.events[key], evt)

	// Prune old events (keep last 30 minutes).
	cutoff := time.Now().Add(-30 * time.Minute)
	d.events[key] = pruneShieldEvents(d.events[key], cutoff)

	// Update baseline (event rate only — version updated after rules).
	d.updateBaselineRate(evt)

	// Update fleet status.
	if evt.Category == CategoryAgentHealth {
		status := strings.ToLower(evt.Metadata["status"])
		d.fleet.UpdateAgent(key, status == "active")
	}

	// Run detection rules.
	var triggered []*ShieldAlert
	for _, rule := range d.rules {
		if alert := rule.detect(d, evt); alert != nil {
			d.alerts = append(d.alerts, alert)
			triggered = append(triggered, alert)
		}
	}

	// Update agent version after rules (so downgrade detection sees the old version).
	d.updateBaselineVersion(evt)

	if len(triggered) == 0 {
		return nil
	}
	return triggered
}

// AssessRisk computes a composite risk score for an asset based on recent alerts.
func (d *Detector) AssessRisk(tenantID int64, assetID string) float64 {
	d.mu.RLock()
	defer d.mu.RUnlock()

	score := 0.0
	cutoff := time.Now().Add(-24 * time.Hour)

	for _, alert := range d.alerts {
		if alert.TenantID != tenantID || alert.AssetID != assetID {
			continue
		}
		if alert.CreatedAt.Before(cutoff) {
			continue
		}
		score += alert.RiskScore
	}

	if score > 100 {
		score = 100
	}
	return score
}

// GetBaseline returns the baseline for an asset, or nil if none exists.
func (d *Detector) GetBaseline(tenantID int64, assetID string) *AgentBaseline {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.baselines[assetKey(tenantID, assetID)]
}

// Alerts returns all alerts (for testing/export).
func (d *Detector) Alerts() []*ShieldAlert {
	d.mu.RLock()
	defer d.mu.RUnlock()
	out := make([]*ShieldAlert, len(d.alerts))
	copy(out, d.alerts)
	return out
}

func (d *Detector) ensureBaseline(evt *ShieldEvent) *AgentBaseline {
	key := assetKey(evt.TenantID, evt.AssetID)
	bl, ok := d.baselines[key]
	if !ok {
		bl = &AgentBaseline{
			TenantID: evt.TenantID,
			AssetID:  evt.AssetID,
			Provider: evt.Provider,
		}
		d.baselines[key] = bl
	}
	return bl
}

func (d *Detector) updateBaselineRate(evt *ShieldEvent) {
	bl := d.ensureBaseline(evt)
	bl.LastSeen = evt.Timestamp

	if evt.EventRate > 0 {
		UpdateBaseline(bl, evt.EventRate)
	}
}

func (d *Detector) updateBaselineVersion(evt *ShieldEvent) {
	bl := d.ensureBaseline(evt)
	if v, ok := evt.Metadata["agent_version"]; ok && v != "" {
		bl.AgentVersion = v
	}
}

// --- Detection rules ---

func detectBYOVDLoad(d *Detector, evt *ShieldEvent) *ShieldAlert {
	if evt.Category != CategoryDriverLoad || evt.DriverHash == "" {
		return nil
	}

	hash := strings.ToLower(evt.DriverHash)
	driver, ok := d.lolDrivers[hash]
	if !ok {
		return nil
	}

	return &ShieldAlert{
		TenantID:    evt.TenantID,
		AssetID:     evt.AssetID,
		Hostname:    evt.Hostname,
		ThreatType:  ThreatBYOVDLoad,
		Severity:    "critical",
		Description: fmt.Sprintf("vulnerable driver loaded: %s (%s)", driver.FileName, truncHash(hash)),
		Evidence: []string{
			fmt.Sprintf("driver: %s", driver.FileName),
			fmt.Sprintf("sha256: %s", hash),
			fmt.Sprintf("category: %s", driver.Category),
		},
		MITREIDs:  []string{"T1068", "T1562.001"},
		RiskScore: 95,
		CreatedAt: time.Now(),
	}
}

func detectEDRProcessKill(d *Detector, evt *ShieldEvent) *ShieldAlert {
	if evt.Category != CategoryProcessTampering {
		return nil
	}

	action := strings.ToLower(evt.Metadata["action"])
	if action != "killed" && action != "terminated" {
		return nil
	}

	return &ShieldAlert{
		TenantID:    evt.TenantID,
		AssetID:     evt.AssetID,
		Hostname:    evt.Hostname,
		ThreatType:  ThreatEDRProcessKill,
		Severity:    "critical",
		Description: fmt.Sprintf("edr process killed: %s on %s", evt.ProcessName, evt.Hostname),
		Evidence: []string{
			fmt.Sprintf("process: %s", evt.ProcessName),
			fmt.Sprintf("provider: %s", evt.Provider),
		},
		MITREIDs:  []string{"T1562.001"},
		RiskScore: 90,
		CreatedAt: time.Now(),
	}
}

func detectEDRSilencing(d *Detector, evt *ShieldEvent) *ShieldAlert {
	if evt.Category != CategoryAgentHealth {
		return nil
	}

	status := strings.ToLower(evt.Metadata["status"])
	prevStatus := strings.ToLower(evt.Metadata["previous_status"])

	if prevStatus != "active" || status != "inactive" {
		return nil
	}

	// Missing reachability is not evidence that the host went offline. Only
	// explicitly unreachable hosts suppress this agent transition alert.
	reachable := strings.ToLower(strings.TrimSpace(evt.Metadata["host_reachable"]))
	if reachable == "false" || reachable == "no" || reachable == "0" {
		return nil
	}
	detail := "status changed active->inactive while host reachable"
	reachability := "host reachable: true"
	if reachable != "true" && reachable != "yes" && reachable != "1" {
		detail = "status changed active->inactive, host reachability unknown"
		reachability = "host reachable: unknown"
	}

	return &ShieldAlert{
		TenantID:    evt.TenantID,
		AssetID:     evt.AssetID,
		Hostname:    evt.Hostname,
		ThreatType:  ThreatEDRSilencing,
		Severity:    "critical",
		Description: fmt.Sprintf("possible edr agent silencing on %s: %s", evt.Hostname, detail),
		Evidence: []string{
			fmt.Sprintf("provider: %s", evt.Provider),
			reachability,
		},
		MITREIDs:  []string{"T1562.001"},
		RiskScore: 90,
		CreatedAt: time.Now(),
	}
}

func detectTelemetryGap(d *Detector, evt *ShieldEvent) *ShieldAlert {
	if evt.Category != CategoryTelemetryGap && evt.EventRate <= 0 {
		return nil
	}

	key := assetKey(evt.TenantID, evt.AssetID)
	bl, ok := d.baselines[key]
	if !ok || bl.AvgEventRate <= 0 {
		return nil
	}

	deviation := BaselineDeviation(bl.AvgEventRate, evt.EventRate)
	if deviation < 80 {
		return nil
	}

	return &ShieldAlert{
		TenantID:    evt.TenantID,
		AssetID:     evt.AssetID,
		Hostname:    evt.Hostname,
		ThreatType:  ThreatTelemetryGap,
		Severity:    "high",
		Description: fmt.Sprintf("telemetry gap on %s: event rate %.1f vs baseline %.1f (%.0f%% deviation)", evt.Hostname, evt.EventRate, bl.AvgEventRate, deviation),
		Evidence: []string{
			fmt.Sprintf("current rate: %.1f", evt.EventRate),
			fmt.Sprintf("baseline rate: %.1f", bl.AvgEventRate),
			fmt.Sprintf("deviation: %.0f%%", deviation),
		},
		MITREIDs:  []string{"T1562.006"},
		RiskScore: 80,
		CreatedAt: time.Now(),
	}
}

func detectCallbackTampering(d *Detector, evt *ShieldEvent) *ShieldAlert {
	if evt.Category != CategoryCallbackIntegrity {
		return nil
	}

	action := strings.ToLower(evt.Metadata["action"])
	if action != "removed" && action != "modified" {
		return nil
	}

	return &ShieldAlert{
		TenantID:    evt.TenantID,
		AssetID:     evt.AssetID,
		Hostname:    evt.Hostname,
		ThreatType:  ThreatCallbackTampering,
		Severity:    "critical",
		Description: fmt.Sprintf("kernel callback %s on %s", action, evt.Hostname),
		Evidence: []string{
			fmt.Sprintf("callback action: %s", action),
			fmt.Sprintf("provider: %s", evt.Provider),
		},
		MITREIDs:  []string{"T1562.001"},
		RiskScore: 95,
		CreatedAt: time.Now(),
	}
}

func detectWFPFilterTampering(d *Detector, evt *ShieldEvent) *ShieldAlert {
	if evt.Category != CategoryNetworkFilter {
		return nil
	}

	filterAction := strings.ToLower(evt.Metadata["filter_action"])
	if filterAction != "block" {
		return nil
	}

	target := evt.Metadata["target_process"]
	if target == "" {
		return nil
	}

	return &ShieldAlert{
		TenantID:    evt.TenantID,
		AssetID:     evt.AssetID,
		Hostname:    evt.Hostname,
		ThreatType:  ThreatWFPFilterTampering,
		Severity:    "critical",
		Description: fmt.Sprintf("wfp filter blocking edr comms for %s on %s", target, evt.Hostname),
		Evidence: []string{
			fmt.Sprintf("target process: %s", target),
			"filter action: block",
		},
		MITREIDs:  []string{"T1562.001"},
		RiskScore: 90,
		CreatedAt: time.Now(),
	}
}

func detectETWTampering(d *Detector, evt *ShieldEvent) *ShieldAlert {
	if evt.Category != CategoryCallbackIntegrity {
		return nil
	}

	etwAction := strings.ToLower(evt.Metadata["etw_action"])
	if etwAction != "disabled" && etwAction != "patched" {
		return nil
	}

	return &ShieldAlert{
		TenantID:    evt.TenantID,
		AssetID:     evt.AssetID,
		Hostname:    evt.Hostname,
		ThreatType:  ThreatETWTampering,
		Severity:    "high",
		Description: fmt.Sprintf("etw provider %s on %s", etwAction, evt.Hostname),
		Evidence: []string{
			fmt.Sprintf("etw action: %s", etwAction),
			fmt.Sprintf("provider: %s", evt.Provider),
		},
		MITREIDs:  []string{"T1562.006"},
		RiskScore: 85,
		CreatedAt: time.Now(),
	}
}

func detectFleetEDROutage(d *Detector, evt *ShieldEvent) *ShieldAlert {
	if evt.Category != CategoryAgentHealth {
		return nil
	}

	pct := d.fleet.OfflinePercent(15 * time.Minute)
	if pct < 10 {
		return nil
	}

	hosts := d.fleet.RecentOfflineHosts(15 * time.Minute)
	evidence := []string{
		fmt.Sprintf("offline percentage: %.1f%%", pct),
		fmt.Sprintf("total agents: %d", d.fleet.TotalAgents()),
	}
	for i, h := range hosts {
		if i >= 5 {
			evidence = append(evidence, fmt.Sprintf("... and %d more", len(hosts)-5))
			break
		}
		evidence = append(evidence, fmt.Sprintf("offline: %s", h))
	}

	return &ShieldAlert{
		TenantID:    evt.TenantID,
		AssetID:     "fleet",
		Hostname:    "fleet-wide",
		ThreatType:  ThreatFleetEDROutage,
		Severity:    "critical",
		Description: fmt.Sprintf("fleet edr outage: %.1f%% of agents offline within 15 minutes", pct),
		Evidence:    evidence,
		MITREIDs:    []string{"T1562.001"},
		RiskScore:   95,
		CreatedAt:   time.Now(),
	}
}

func detectCanaryViolation(d *Detector, evt *ShieldEvent) *ShieldAlert {
	if evt.Category != CategoryCanaryMissing {
		return nil
	}

	expired := d.canary.CheckExpired()
	if len(expired) == 0 {
		return nil
	}

	return &ShieldAlert{
		TenantID:    evt.TenantID,
		AssetID:     evt.AssetID,
		Hostname:    evt.Hostname,
		ThreatType:  ThreatCanaryViolation,
		Severity:    "high",
		Description: fmt.Sprintf("canary violation: %d canary events missing on %s", len(expired), evt.Hostname),
		Evidence:    expired,
		MITREIDs:    []string{"T1562.006"},
		RiskScore:   85,
		CreatedAt:   time.Now(),
	}
}

func detectAgentDowngrade(d *Detector, evt *ShieldEvent) *ShieldAlert {
	if evt.Category != CategoryAgentHealth {
		return nil
	}

	currentVersion := evt.Metadata["agent_version"]
	if currentVersion == "" {
		return nil
	}

	key := assetKey(evt.TenantID, evt.AssetID)
	bl, ok := d.baselines[key]
	if !ok || bl.AgentVersion == "" {
		return nil
	}

	order, comparable := compareAgentVersions(currentVersion, bl.AgentVersion)
	if !comparable || order >= 0 {
		return nil
	}

	return &ShieldAlert{
		TenantID:    evt.TenantID,
		AssetID:     evt.AssetID,
		Hostname:    evt.Hostname,
		ThreatType:  ThreatAgentDowngrade,
		Severity:    "high",
		Description: fmt.Sprintf("agent downgraded on %s: %s -> %s", evt.Hostname, bl.AgentVersion, currentVersion),
		Evidence: []string{
			fmt.Sprintf("baseline version: %s", bl.AgentVersion),
			fmt.Sprintf("current version: %s", currentVersion),
		},
		MITREIDs:  []string{"T1562.001"},
		RiskScore: 75,
		CreatedAt: time.Now(),
	}
}

func detectMiniFilterDetach(d *Detector, evt *ShieldEvent) *ShieldAlert {
	if evt.Category != CategoryCallbackIntegrity {
		return nil
	}

	mfAction := strings.ToLower(evt.Metadata["minifilter_action"])
	if mfAction != "detached" && mfAction != "removed" {
		return nil
	}

	return &ShieldAlert{
		TenantID:    evt.TenantID,
		AssetID:     evt.AssetID,
		Hostname:    evt.Hostname,
		ThreatType:  ThreatMiniFilterDetach,
		Severity:    "critical",
		Description: fmt.Sprintf("edr minifilter %s on %s", mfAction, evt.Hostname),
		Evidence: []string{
			fmt.Sprintf("minifilter action: %s", mfAction),
			fmt.Sprintf("altitude: %s", evt.Metadata["altitude"]),
		},
		MITREIDs:  []string{"T1562.001"},
		RiskScore: 90,
		CreatedAt: time.Now(),
	}
}

func detectDriverExploitChain(d *Detector, evt *ShieldEvent) *ShieldAlert {
	if evt.Category != CategoryProcessTampering {
		return nil
	}

	action := strings.ToLower(evt.Metadata["action"])
	if action != "killed" && action != "terminated" {
		return nil
	}

	// Look for a BYOVD load on same asset within the last 60 seconds.
	key := assetKey(evt.TenantID, evt.AssetID)
	events := d.events[key]

	cutoff := evt.Timestamp.Add(-60 * time.Second)
	for _, prev := range events {
		if prev.Timestamp.Before(cutoff) {
			continue
		}
		if prev.Category != CategoryDriverLoad || prev.DriverHash == "" {
			continue
		}
		hash := strings.ToLower(prev.DriverHash)
		driver, ok := d.lolDrivers[hash]
		if !ok {
			continue
		}

		return &ShieldAlert{
			TenantID:    evt.TenantID,
			AssetID:     evt.AssetID,
			Hostname:    evt.Hostname,
			ThreatType:  ThreatDriverExploitChain,
			Severity:    "critical",
			Description: fmt.Sprintf("driver exploit chain: %s loaded then edr killed on %s within 60s", driver.FileName, evt.Hostname),
			Evidence: []string{
				fmt.Sprintf("driver: %s (%s)", driver.FileName, truncHash(hash)),
				fmt.Sprintf("edr process killed: %s", evt.ProcessName),
				fmt.Sprintf("time delta: %s", evt.Timestamp.Sub(prev.Timestamp).Round(time.Second)),
			},
			MITREIDs:  []string{"T1068", "T1562.001"},
			RiskScore: 100,
			CreatedAt: time.Now(),
		}
	}

	return nil
}

// --- helpers ---

func assetKey(tenantID int64, assetID string) string {
	return fmt.Sprintf("%d:%s", tenantID, assetID)
}

func truncHash(h string) string {
	if len(h) > 16 {
		return h[:16]
	}
	return h
}

func pruneShieldEvents(events []*ShieldEvent, cutoff time.Time) []*ShieldEvent {
	var kept []*ShieldEvent
	for _, e := range events {
		if !e.Timestamp.Before(cutoff) {
			kept = append(kept, e)
		}
	}
	return kept
}
