// Package agent defines the wire protocol shared between ZDS endpoint agents and
// the server, plus the server-side collector framework that gathers data on a
// host.
//
// Two concerns live here:
//
//   - Protocol types (this file): the request/response structs for registration,
//     heartbeat, result submission, and task polling, along with the payload
//     shapes agents report (SoftwareItem, OpenPort, ServiceInfo, SystemInfo,
//     InstalledPatch). Both the agent and the API handlers marshal these, so any
//     change must stay compatible on both ends.
//   - Collectors (collector.go and collector_*.go): pluggable Collector
//     implementations (FIM, process, netconn, shadowbuilder, …) registered in a
//     global registry and driven by RunCollectors, each on its own Interval. Many
//     collectors split into platform-specific files via build tags
//     (collector_*_linux.go, _windows.go, _darwin.go); the same pattern covers
//     screen capture, input injection, and PTY terminals for remote sessions.
//
// Where to look if it breaks: a registered-but-silent collector usually means a
// platform reader returned an error (swallowed per-cycle in RunCollectors); a
// "no collector" issue means RegisterCollector was never called for that name.
package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
)

// RegistrationRequest is sent by an agent to register with the server.
type RegistrationRequest struct {
	Hostname     string `json:"hostname"`
	IPAddress    string `json:"ip_address"`
	OSFamily     string `json:"os_family"`
	OSVersion    string `json:"os_version"`
	AgentVersion string `json:"agent_version"`
	TenantSlug   string `json:"tenant_slug"`
	// EnrollSecret is the tenant's enrollment token. Required when the target
	// tenant has a non-empty secret; it binds an agent to the one customer it was
	// issued for, so it cannot register into another tenant.
	EnrollSecret string `json:"enroll_secret"`
}

// RegistrationResponse is returned after agent registration.
type RegistrationResponse struct {
	AgentID                 string `json:"agent_id"` // UUID
	TenantID                int64  `json:"tenant_id,omitempty"`
	Token                   string `json:"token"` // JWT or API key for future requests
	Accepted                bool   `json:"accepted"`
	SentinelAuthorityPubHex string `json:"sentinel_authority_pub_hex,omitempty"` // Server-only Ed25519 public key for verifying containment orders
	// mTLS enrollment (present only when the server runs with --mtls). The agent
	// stores these and presents ClientCert on every subsequent connection.
	ClientCert string `json:"client_cert,omitempty"` // PEM, CN = AgentID
	ClientKey  string `json:"client_key,omitempty"`  // PEM
	CACert     string `json:"ca_cert,omitempty"`     // PEM, the issuing CA
}

// HeartbeatRequest is sent periodically by agents.
type HeartbeatRequest struct {
	AgentID       string `json:"agent_id"`
	Status        string `json:"status"` // "healthy", "degraded", "error"
	Uptime        int64  `json:"uptime_seconds"`
	LastScanTime  string `json:"last_scan_time,omitempty"`
	FindingCount  int    `json:"finding_count"`
	SoftwareCount int    `json:"software_count"`
}

// HeartbeatResponse is returned after a heartbeat.
type HeartbeatResponse struct {
	Acknowledged bool     `json:"acknowledged"`
	Commands     []string `json:"commands,omitempty"` // pending commands for agent
}

// ResultSubmission is sent by agents to submit scan results.
type ResultSubmission struct {
	SubmissionID string          `json:"submission_id,omitempty"` // v2 stable identity, retained across retries
	AgentID      string          `json:"agent_id"`
	ScanType     string          `json:"scan_type"` // "software_inventory", "open_ports", "system_info", "running_services", "installed_patches"
	Results      json.RawMessage `json:"results"`
}

// ResultResponse is returned after result submission.
type ResultResponse struct {
	SubmissionID string `json:"submission_id,omitempty"` // exact durable acknowledgement for v2
	Accepted     bool   `json:"accepted"`
	Message      string `json:"message,omitempty"`
}

// TaskResultSubmission is the terminal outcome retained before delivery.
type TaskResultSubmission struct {
	Status   string `json:"status"`
	Result   string `json:"result"`
	ExitCode int    `json:"exit_code"`
	Error    string `json:"error"`
}

type TaskResultResponse struct {
	Status        string `json:"status"`
	TaskID        string `json:"task_id"`
	ContentSHA256 string `json:"content_sha256"`
}

func TaskResultDigest(result TaskResultSubmission) string {
	raw, _ := json.Marshal(result)
	hash := sha256.Sum256(raw)
	return hex.EncodeToString(hash[:])
}

// TaskPollResponse is returned when agents poll for pending tasks.
type TaskPollResponse struct {
	Tasks []AgentTask `json:"tasks"`
}

// AgentTask is a command queued for an agent to execute.
type AgentTask struct {
	TaskID  string `json:"task_id"`
	Command string `json:"command"` // "scan_ports", "collect_software", "collect_patches", "collect_services", "run_command"
	Params  string `json:"params,omitempty"`
}

// SoftwareItem represents a single installed application reported by an agent.
type SoftwareItem struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Vendor  string `json:"vendor,omitempty"`
}

// OpenPort represents a listening port reported by an agent.
type OpenPort struct {
	Port     int    `json:"port"`
	Protocol string `json:"protocol"` // "tcp", "udp"
	Process  string `json:"process,omitempty"`
	PID      int    `json:"pid,omitempty"`
	BindAddr string `json:"bind_addr,omitempty"`
}

// ServiceInfo represents a running Windows service.
type ServiceInfo struct {
	Name        string `json:"name"`
	DisplayName string `json:"display_name"`
	Status      string `json:"status"` // "running", "stopped", "paused"
	StartType   string `json:"start_type"`
	PID         int    `json:"pid,omitempty"`
}

// SystemInfo is the full system snapshot reported by an agent.
type SystemInfo struct {
	Hostname      string `json:"hostname"`
	IPAddress     string `json:"ip_address"`
	OSFamily      string `json:"os_family"`
	OSVersion     string `json:"os_version"`
	OSBuild       string `json:"os_build"`
	Architecture  string `json:"architecture"`
	Domain        string `json:"domain"`
	TotalMemoryMB int64  `json:"total_memory_mb"`
	DiskTotalGB   int64  `json:"disk_total_gb"`
	DiskFreeGB    int64  `json:"disk_free_gb"`
	CPUCores      int    `json:"cpu_cores"`
	LastBoot      string `json:"last_boot"`
}

// InstalledPatch represents a Windows update/hotfix.
type InstalledPatch struct {
	KBID        string `json:"kb_id"`
	Title       string `json:"title"`
	InstalledOn string `json:"installed_on"`
}
