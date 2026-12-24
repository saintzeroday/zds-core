// Package edr provides a universal interface over EDR/XDR/AV vendors so the
// rest of ZDS sees one normalized model regardless of source. Supported vendors
// (each in a subpackage that self-registers via init): Wazuh, CrowdStrike,
// SentinelOne, and Microsoft Defender.
//
// The spine is EDRProvider (normalize.go): every vendor maps its native data
// into NormalizedEndpoint / NormalizedAlert / NormalizedVuln. The Normalize*
// helpers here collapse vendor-specific severity/status/category vocabularies
// onto ZDS's. Get(name, config) returns a registered provider (registry.go);
// the Sync* functions (sync.go) pull from a provider and upsert into the store
// as assets and findings, keyed by the EDR agent->asset mapping.
//
// Security note: TLS verification is ON by default. Skipping it (for
// self-signed manager certs) is gated behind an explicit operator flag per
// vendor (e.g. Wazuh's "insecure"=="true"); it is never silently disabled.
//
// Where to look if it breaks: an "unknown edr provider" error means the
// vendor subpackage was not imported. Alerts/vulns that sync but attach to no
// asset point at a missing EDR agent mapping (SyncEndpoints must run first).
package edr

import (
	"strings"
	"time"
)

// EDRProvider is the universal interface for all EDR/XDR/AV integrations.
// Each vendor implements this to normalize their data into ZDS types.
type EDRProvider interface {
	// Name returns the provider identifier (e.g. "wazuh", "crowdstrike").
	Name() string
	// Authenticate establishes a session with the provider API.
	Authenticate() error
	// ListEndpoints returns normalized endpoint data with pagination.
	ListEndpoints(limit, offset int) ([]NormalizedEndpoint, int, error)
	// ListAlerts returns normalized alert data with pagination.
	ListAlerts(limit, offset int) ([]NormalizedAlert, int, error)
	// ListVulnerabilities returns normalized vulnerability data for a given agent.
	ListVulnerabilities(agentID string, limit, offset int) ([]NormalizedVuln, int, error)
}

// EndpointIsolator is an optional capability interface an EDRProvider may also
// implement to support network-isolating (containing) an endpoint. The workflow
// isolate_host action type-asserts the provider to this; providers that do not
// implement it degrade to logging intent rather than failing. Kept separate
// from EDRProvider so adding isolation to one vendor never forces stubs on the
// others, and so providers compiled without it still satisfy EDRProvider.
type EndpointIsolator interface {
	// IsolateEndpoint network-isolates the endpoint identified by its
	// provider-native external ID (NormalizedEndpoint.ExternalID). It returns
	// nil on a successful request to the provider's isolation API.
	IsolateEndpoint(externalID string) error
}

// NormalizedEndpoint is the universal representation of an endpoint/agent.
type NormalizedEndpoint struct {
	ExternalID   string
	Hostname     string
	IP           string
	OSFamily     string
	OSVersion    string
	Status       string // "active", "inactive", "isolated"
	LastSeen     time.Time
	AgentVersion string
	Tags         []string
}

// NormalizedAlert is the universal representation of a security alert.
type NormalizedAlert struct {
	ExternalID  string
	EndpointID  string
	Timestamp   time.Time
	Severity    string // zds severity: "critical","high","medium","low","info"
	Title       string
	Description string
	Category    string // "malware", "exploit", "policy", "network", "behavior"
	MITREIDs    []string
	RawData     map[string]interface{}
}

// NormalizedVuln is the universal representation of a vulnerability on an endpoint.
type NormalizedVuln struct {
	EndpointID  string
	CVE         string
	PackageName string
	Version     string
	Severity    string
	CVSS3Score  float64
}

// NormalizeSeverity maps vendor-specific severity strings to ZDS severity.
// Returns lowercase ZDS severity: "critical", "high", "medium", "low", "info".
func NormalizeSeverity(vendor, raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch s {
	case "critical":
		return "critical"
	case "high":
		return "high"
	case "medium":
		return "medium"
	case "low":
		return "low"
	case "informational", "info":
		return "info"
	default:
		return "info"
	}
}

// WazuhLevelToSeverity converts a Wazuh rule level (0-15) to ZDS severity.
func WazuhLevelToSeverity(level int) string {
	switch {
	case level >= 12:
		return "critical"
	case level >= 8:
		return "high"
	case level >= 5:
		return "medium"
	case level >= 3:
		return "low"
	default:
		return "info"
	}
}

// NormalizeStatus maps vendor-specific agent status to ZDS status.
func NormalizeStatus(vendor, raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch vendor {
	case "wazuh":
		switch s {
		case "active":
			return "active"
		case "disconnected", "never_connected", "pending":
			return "inactive"
		default:
			return "inactive"
		}
	case "crowdstrike":
		switch s {
		case "normal", "online":
			return "active"
		case "contained", "containment_pending", "lift_containment_pending":
			return "isolated"
		default:
			return "inactive"
		}
	case "sentinelone":
		switch s {
		case "online":
			return "active"
		case "offline":
			return "inactive"
		case "isolated":
			return "isolated"
		default:
			return "inactive"
		}
	case "defender":
		switch s {
		case "active":
			return "active"
		case "inactive", "impairedcommunication", "nocommunication":
			return "inactive"
		case "isolated":
			return "isolated"
		default:
			return "inactive"
		}
	default:
		if s == "active" || s == "online" {
			return "active"
		}
		return "inactive"
	}
}

// NormalizeCategory maps vendor-specific alert categories to ZDS categories.
func NormalizeCategory(vendor, raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch {
	case strings.Contains(s, "malware") || strings.Contains(s, "virus") || strings.Contains(s, "trojan"):
		return "malware"
	case strings.Contains(s, "exploit") || strings.Contains(s, "vulnerability"):
		return "exploit"
	case strings.Contains(s, "policy") || strings.Contains(s, "compliance") || strings.Contains(s, "audit"):
		return "policy"
	case strings.Contains(s, "network") || strings.Contains(s, "firewall") || strings.Contains(s, "dns"):
		return "network"
	case strings.Contains(s, "behavior") || strings.Contains(s, "suspicious") || strings.Contains(s, "anomal"):
		return "behavior"
	default:
		return "behavior"
	}
}
