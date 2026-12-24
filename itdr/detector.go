package itdr

import (
	"fmt"
	"math"
	"strings"
	"sync"
	"time"
)

// detectionRule defines a rule that evaluates an event against buffered history.
type detectionRule struct {
	name   string
	detect func(d *Detector, evt *IdentityEvent) *IdentityAlert
}

// Detector is the ITDR detection engine. It maintains in-memory baselines
// and event buffers for real-time detection.
//
// GOTCHA: All state is in-memory. On restart, baselines and event history are lost.
// The detector mutex protects ALL state (baselines, events, ipEvents, alerts).
// RecordEvent holds a write lock for the duration of event ingestion + rule evaluation.
// This is acceptable for moderate event volumes but would need sharding for
// high-throughput deployments (thousands of events/sec).
//
// Map keys use "tenantID:userID" or "tenantID:sourceIP" format to ensure
// multi-tenant isolation -- events from different tenants never trigger cross-tenant alerts.
type Detector struct {
	mu        sync.RWMutex
	rules     []detectionRule
	baselines map[string]*IdentityBaseline // key: tenantID:userID
	events    map[string][]*IdentityEvent  // key: tenantID:userID
	ipEvents  map[string][]*IdentityEvent  // key: tenantID:sourceIP
	alerts    []*IdentityAlert
}

// NewDetector creates a detector with default detection rules.
func NewDetector() *Detector {
	d := &Detector{
		baselines: make(map[string]*IdentityBaseline),
		events:    make(map[string][]*IdentityEvent),
		ipEvents:  make(map[string][]*IdentityEvent),
	}

	d.rules = []detectionRule{
		{name: ThreatImpossibleTravel, detect: detectImpossibleTravel},
		{name: ThreatCredentialSpray, detect: detectCredentialSpray},
		{name: ThreatBruteForce, detect: detectBruteForce},
		{name: ThreatPrivilegeEscalation, detect: detectPrivilegeEscalation},
		{name: ThreatServiceAccountAbuse, detect: detectServiceAccountAbuse},
		{name: ThreatMFABypass, detect: detectMFABypass},
		{name: ThreatDeviceCodePhishing, detect: detectDeviceCodePhishing},
		{name: ThreatRogueMFAEnrollment, detect: detectRogueMFAEnrollment},
		{name: ThreatOAuthAbuse, detect: detectOAuthAbuse},
		{name: ThreatPostResetTokenReplay, detect: detectPostResetTokenReplay},
	}

	return d
}

// RecordEvent ingests an event, updates baselines, runs detection rules,
// and returns an alert if a threat is detected (nil otherwise).
func (d *Detector) RecordEvent(evt *IdentityEvent) *IdentityAlert {
	d.mu.Lock()
	defer d.mu.Unlock()

	if evt.Timestamp.IsZero() {
		evt.Timestamp = time.Now()
	}

	key := userKey(evt.TenantID, evt.UserID)
	ipKey := ipEventKey(evt.TenantID, evt.SourceIP)

	// Buffer the event.
	d.events[key] = append(d.events[key], evt)
	if evt.SourceIP != "" {
		d.ipEvents[ipKey] = append(d.ipEvents[ipKey], evt)
	}

	// Prune old events (keep last 30 minutes).
	cutoff := time.Now().Add(-30 * time.Minute)
	d.events[key] = pruneEvents(d.events[key], cutoff)
	if evt.SourceIP != "" {
		d.ipEvents[ipKey] = pruneEvents(d.ipEvents[ipKey], cutoff)
	}

	// Bound the alert slice: AssessRisk only scores alerts from the last 24h, so
	// older ones are dead weight (and would otherwise grow without limit).
	alertCutoff := time.Now().Add(-24 * time.Hour)
	if len(d.alerts) > 0 && d.alerts[0].CreatedAt.Before(alertCutoff) {
		kept := d.alerts[:0]
		for _, al := range d.alerts {
			if !al.CreatedAt.Before(alertCutoff) {
				kept = append(kept, al)
			}
		}
		d.alerts = kept
	}

	// Update baseline.
	d.updateBaseline(evt)

	// Run detection rules.
	for _, rule := range d.rules {
		if alert := rule.detect(d, evt); alert != nil {
			d.alerts = append(d.alerts, alert)
			return alert
		}
	}

	return nil
}

// AssessRisk computes a composite risk score for a user based on recent alerts.
func (d *Detector) AssessRisk(tenantID int64, userID string) float64 {
	d.mu.RLock()
	defer d.mu.RUnlock()

	score := 0.0
	cutoff := time.Now().Add(-24 * time.Hour)

	for _, alert := range d.alerts {
		if alert.TenantID != tenantID || alert.UserID != userID {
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

// GetBaseline returns the baseline for a user, or nil if none exists.
func (d *Detector) GetBaseline(tenantID int64, userID string) *IdentityBaseline {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.baselines[userKey(tenantID, userID)]
}

// Haversine computes the great-circle distance in kilometers between
// two points specified by latitude and longitude in degrees.
// Used by detectImpossibleTravel to determine if a user could have
// physically traveled between two login locations in the elapsed time.
// Threshold: >500km in <1 hour triggers an alert.
func Haversine(lat1, lon1, lat2, lon2 float64) float64 {
	const earthRadiusKm = 6371.0

	dLat := degreesToRadians(lat2 - lat1)
	dLon := degreesToRadians(lon2 - lon1)

	lat1Rad := degreesToRadians(lat1)
	lat2Rad := degreesToRadians(lat2)

	a := math.Sin(dLat/2)*math.Sin(dLat/2) +
		math.Cos(lat1Rad)*math.Cos(lat2Rad)*math.Sin(dLon/2)*math.Sin(dLon/2)
	c := 2 * math.Atan2(math.Sqrt(a), math.Sqrt(1-a))

	return earthRadiusKm * c
}

func degreesToRadians(deg float64) float64 {
	return deg * math.Pi / 180
}

func (d *Detector) updateBaseline(evt *IdentityEvent) {
	key := userKey(evt.TenantID, evt.UserID)
	bl, ok := d.baselines[key]
	if !ok {
		bl = &IdentityBaseline{
			TenantID: evt.TenantID,
			UserID:   evt.UserID,
		}
		d.baselines[key] = bl
	}

	bl.LastSeen = evt.Timestamp

	if evt.SourceIP != "" && !containsStr(bl.TypicalIPs, evt.SourceIP) {
		bl.TypicalIPs = append(bl.TypicalIPs, evt.SourceIP)
	}

	if evt.SourceGeo != nil {
		found := false
		for _, g := range bl.TypicalGeos {
			if g.Country == evt.SourceGeo.Country && g.City == evt.SourceGeo.City {
				found = true
				break
			}
		}
		if !found {
			bl.TypicalGeos = append(bl.TypicalGeos, *evt.SourceGeo)
		}
	}

	hour := evt.Timestamp.Hour()
	if !containsInt(bl.TypicalHours, hour) {
		bl.TypicalHours = append(bl.TypicalHours, hour)
	}

	if mfa, ok := evt.Metadata["mfa"]; ok {
		method := "mfa=" + mfa
		if !containsStr(bl.AuthMethods, method) {
			bl.AuthMethods = append(bl.AuthMethods, method)
		}
	}
}

// --- Detection rules ---

func detectImpossibleTravel(d *Detector, evt *IdentityEvent) *IdentityAlert {
	if evt.SourceGeo == nil {
		return nil
	}

	key := userKey(evt.TenantID, evt.UserID)
	events := d.events[key]

	for i := len(events) - 2; i >= 0; i-- {
		prev := events[i]
		if prev.SourceGeo == nil {
			continue
		}

		timeDiff := evt.Timestamp.Sub(prev.Timestamp)
		if timeDiff <= 0 || timeDiff > time.Hour {
			continue
		}

		dist := Haversine(prev.SourceGeo.Lat, prev.SourceGeo.Lon,
			evt.SourceGeo.Lat, evt.SourceGeo.Lon)

		if dist > 500 {
			return &IdentityAlert{
				TenantID:    evt.TenantID,
				UserID:      evt.UserID,
				ThreatType:  ThreatImpossibleTravel,
				Severity:    "high",
				Description: fmt.Sprintf("impossible travel detected: %.0f km in %s", dist, timeDiff.Round(time.Second)),
				Evidence: []string{
					fmt.Sprintf("previous: %s (%s, %s) at %s",
						prev.SourceIP, prev.SourceGeo.City, prev.SourceGeo.Country,
						prev.Timestamp.Format(time.RFC3339)),
					fmt.Sprintf("current: %s (%s, %s) at %s",
						evt.SourceIP, evt.SourceGeo.City, evt.SourceGeo.Country,
						evt.Timestamp.Format(time.RFC3339)),
				},
				RiskScore: 80,
				CreatedAt: time.Now(),
			}
		}
	}
	return nil
}

func detectCredentialSpray(d *Detector, evt *IdentityEvent) *IdentityAlert {
	if evt.Success || evt.SourceIP == "" {
		return nil
	}

	ipKey := ipEventKey(evt.TenantID, evt.SourceIP)
	events := d.ipEvents[ipKey]

	cutoff := evt.Timestamp.Add(-5 * time.Minute)
	uniqueUsers := make(map[string]bool)
	for _, e := range events {
		if e.Timestamp.Before(cutoff) {
			continue
		}
		if !e.Success {
			uniqueUsers[e.UserID] = true
		}
	}

	if len(uniqueUsers) > 5 {
		return &IdentityAlert{
			TenantID:    evt.TenantID,
			UserID:      evt.UserID,
			ThreatType:  ThreatCredentialSpray,
			Severity:    "high",
			Description: fmt.Sprintf("credential spray: %d unique users failed from %s in 5 minutes", len(uniqueUsers), evt.SourceIP),
			Evidence: []string{
				fmt.Sprintf("source ip: %s", evt.SourceIP),
				fmt.Sprintf("unique users: %d", len(uniqueUsers)),
			},
			RiskScore: 75,
			CreatedAt: time.Now(),
		}
	}
	return nil
}

func detectBruteForce(d *Detector, evt *IdentityEvent) *IdentityAlert {
	if evt.Success {
		return nil
	}

	key := userKey(evt.TenantID, evt.UserID)
	events := d.events[key]

	cutoff := evt.Timestamp.Add(-5 * time.Minute)
	failures := 0
	for _, e := range events {
		if e.Timestamp.Before(cutoff) {
			continue
		}
		if !e.Success {
			failures++
		}
	}

	if failures > 10 {
		return &IdentityAlert{
			TenantID:    evt.TenantID,
			UserID:      evt.UserID,
			ThreatType:  ThreatBruteForce,
			Severity:    "high",
			Description: fmt.Sprintf("brute force: %d failures for %s in 5 minutes", failures, evt.UserID),
			Evidence: []string{
				fmt.Sprintf("user: %s", evt.UserID),
				fmt.Sprintf("failures: %d", failures),
			},
			RiskScore: 70,
			CreatedAt: time.Now(),
		}
	}
	return nil
}

func detectPrivilegeEscalation(d *Detector, evt *IdentityEvent) *IdentityAlert {
	if evt.Category != CategoryPrivilegeChange {
		return nil
	}

	action := strings.ToLower(evt.Action)
	if !strings.Contains(action, "role_add") && !strings.Contains(action, "group_add") {
		return nil
	}

	meta := ""
	if role, ok := evt.Metadata["role"]; ok {
		meta = role
	}
	if group, ok := evt.Metadata["group"]; ok {
		meta = group
	}

	lower := strings.ToLower(meta)
	if !strings.Contains(lower, "admin") {
		return nil
	}

	return &IdentityAlert{
		TenantID:    evt.TenantID,
		UserID:      evt.UserID,
		ThreatType:  ThreatPrivilegeEscalation,
		Severity:    "critical",
		Description: fmt.Sprintf("privilege escalation: %s added to admin role/group", evt.UserID),
		Evidence: []string{
			fmt.Sprintf("action: %s", evt.Action),
			fmt.Sprintf("target: %s", meta),
		},
		RiskScore: 90,
		CreatedAt: time.Now(),
	}
}

func detectServiceAccountAbuse(d *Detector, evt *IdentityEvent) *IdentityAlert {
	if !strings.HasPrefix(strings.ToLower(evt.Username), "svc_") {
		return nil
	}

	loginType, ok := evt.Metadata["login_type"]
	if !ok {
		return nil
	}
	if strings.ToLower(loginType) != "interactive" {
		return nil
	}

	return &IdentityAlert{
		TenantID:    evt.TenantID,
		UserID:      evt.UserID,
		ThreatType:  ThreatServiceAccountAbuse,
		Severity:    "high",
		Description: fmt.Sprintf("service account %s used for interactive login", evt.Username),
		Evidence: []string{
			fmt.Sprintf("username: %s", evt.Username),
			fmt.Sprintf("source ip: %s", evt.SourceIP),
		},
		RiskScore: 70,
		CreatedAt: time.Now(),
	}
}

func detectMFABypass(d *Detector, evt *IdentityEvent) *IdentityAlert {
	if !evt.Success {
		return nil
	}

	mfa, ok := evt.Metadata["mfa"]
	if !ok || mfa != "false" {
		return nil
	}

	// Check if baseline has mfa=true.
	key := userKey(evt.TenantID, evt.UserID)
	bl, ok := d.baselines[key]
	if !ok {
		return nil
	}

	if !containsStr(bl.AuthMethods, "mfa=true") {
		return nil
	}

	return &IdentityAlert{
		TenantID:    evt.TenantID,
		UserID:      evt.UserID,
		ThreatType:  ThreatMFABypass,
		Severity:    "critical",
		Description: fmt.Sprintf("mfa bypass: %s authenticated without mfa", evt.UserID),
		Evidence: []string{
			fmt.Sprintf("user: %s", evt.UserID),
			fmt.Sprintf("baseline has mfa=true"),
		},
		RiskScore: 85,
		CreatedAt: time.Now(),
	}
}

// --- helpers ---

func userKey(tenantID int64, userID string) string {
	return fmt.Sprintf("%d:%s", tenantID, userID)
}

func ipEventKey(tenantID int64, ip string) string {
	return fmt.Sprintf("%d:%s", tenantID, ip)
}

func pruneEvents(events []*IdentityEvent, cutoff time.Time) []*IdentityEvent {
	var kept []*IdentityEvent
	for _, e := range events {
		if !e.Timestamp.Before(cutoff) {
			kept = append(kept, e)
		}
	}
	return kept
}

func containsStr(slice []string, val string) bool {
	for _, s := range slice {
		if s == val {
			return true
		}
	}
	return false
}

func containsInt(slice []int, val int) bool {
	for _, v := range slice {
		if v == val {
			return true
		}
	}
	return false
}
