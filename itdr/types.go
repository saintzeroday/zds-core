// Package itdr implements Identity Threat Detection and Response.
//
// The detection engine maintains in-memory behavioral baselines per user and
// evaluates incoming identity events (authentication, privilege changes, etc.)
// against six detection rules:
//
//  1. Impossible travel: login from two geolocations >500km apart within 1 hour
//  2. Credential spray: >5 unique users fail auth from the same IP in 5 minutes
//  3. Brute force: >10 failed logins for the same user in 5 minutes
//  4. Privilege escalation: user added to an admin role/group
//  5. Service account abuse: service account (svc_*) used for interactive login
//  6. MFA bypass: user authenticates without MFA when their baseline shows MFA=true
//
// Events are buffered in memory for 30 minutes (pruned on each new event).
// Baselines track typical IPs, geolocations, active hours, and auth methods.
//
// Risk scoring: AssessRisk() sums alert risk scores from the last 24 hours,
// capped at 100. Each detection rule assigns its own risk score (70-90 range).
package itdr

import "time"

// Event category constants.
const (
	CategoryAuthentication   = "authentication"
	CategoryPrivilegeChange  = "privilege_change"
	CategoryLateralMovement  = "lateral_movement"
	CategoryCredentialAbuse  = "credential_abuse"
	CategoryAccountLifecycle = "account_lifecycle"
)

// Threat type constants.
const (
	ThreatImpossibleTravel     = "impossible_travel"
	ThreatCredentialSpray      = "credential_spray"
	ThreatBruteForce           = "brute_force"
	ThreatPrivilegeEscalation  = "privilege_escalation"
	ThreatStaleAccount         = "stale_account"
	ThreatMFABypass            = "mfa_bypass"
	ThreatKerberoasting        = "kerberoasting"
	ThreatGoldenTicket         = "golden_ticket"
	ThreatServiceAccountAbuse  = "service_account_abuse"
	ThreatOAuthAbuse           = "oauth_abuse"
	ThreatDeviceCodePhishing   = "device_code_phishing"
	ThreatRogueMFAEnrollment   = "rogue_mfa_enrollment"
	ThreatPostResetTokenReplay = "post_reset_token_replay"
)

// GeoLocation represents a geographic coordinate with metadata.
type GeoLocation struct {
	Lat     float64 `json:"lat"`
	Lon     float64 `json:"lon"`
	Country string  `json:"country"`
	City    string  `json:"city"`
}

// IdentityEvent represents a single identity-related event.
type IdentityEvent struct {
	ID              int64             `json:"id"`
	TenantID        int64             `json:"tenant_id"`
	UserID          string            `json:"user_id"`
	Username        string            `json:"username"`
	Category        string            `json:"category"`
	Action          string            `json:"action"`
	SourceIP        string            `json:"source_ip"`
	SourceGeo       *GeoLocation      `json:"source_geo"`
	DestinationHost string            `json:"destination_host"`
	Success         bool              `json:"success"`
	RiskScore       float64           `json:"risk_score"`
	Metadata        map[string]string `json:"metadata"`
	Timestamp       time.Time         `json:"timestamp"`
}

// IdentityAlert represents a detected identity threat.
type IdentityAlert struct {
	ID             int64     `json:"id"`
	TenantID       int64     `json:"tenant_id"`
	UserID         string    `json:"user_id"`
	ThreatType     string    `json:"threat_type"`
	Severity       string    `json:"severity"`
	Description    string    `json:"description"`
	Evidence       []string  `json:"evidence"`
	RiskScore      float64   `json:"risk_score"`
	Acknowledged   bool      `json:"acknowledged"`
	AcknowledgedBy string    `json:"acknowledged_by"`
	CreatedAt      time.Time `json:"created_at"`
}

// IdentityBaseline represents the normal behavior profile for a user.
type IdentityBaseline struct {
	TenantID           int64         `json:"tenant_id"`
	UserID             string        `json:"user_id"`
	TypicalIPs         []string      `json:"typical_ips"`
	TypicalGeos        []GeoLocation `json:"typical_geos"`
	TypicalHours       []int         `json:"typical_hours"`
	AuthMethods        []string      `json:"auth_methods"`
	DeviceFingerprints []string      `json:"device_fingerprints"`
	LastSeen           time.Time     `json:"last_seen"`
}
