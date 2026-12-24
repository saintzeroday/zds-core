// Package network parses firewall/IDS logs and analyzes network segmentation.
//
// Two layers of entry points:
//   - Parsers (firewall.go, ids.go): pure functions that turn a vendor log line
//     or file into the normalized FlowRecord / IDSAlert structs. Supported
//     sources are pfSense, FortiGate, Palo Alto (flows) and Suricata, Snort (IDS).
//     They skip malformed lines rather than failing the whole batch.
//   - Segmentation (zones.go): AnalyzeSegmentation matches FlowRecords against
//     Zone CIDR definitions and SegmentationRules to surface cross-zone
//     violations. Built-in deny rules (defaultDenyRules) are always applied on
//     top of caller-supplied rules.
//
// Where to look if it breaks: parser fragility is positional — vendor log
// formats are field-index based (see the per-parser comments), so a column
// shift in the source format is the usual culprit. Segmentation false
// positives/negatives trace back to Zone CIDRs or TrustLevel values.
package network

import "time"

// FlowRecord represents a network flow (connection summary).
type FlowRecord struct {
	TenantID     int64     `json:"tenant_id"`
	Timestamp    time.Time `json:"timestamp"`
	SrcIP        string    `json:"src_ip"`
	SrcPort      int       `json:"src_port"`
	DstIP        string    `json:"dst_ip"`
	DstPort      int       `json:"dst_port"`
	Protocol     string    `json:"protocol"` // "tcp", "udp", "icmp"
	BytesSent    int64     `json:"bytes_sent"`
	BytesRecv    int64     `json:"bytes_recv"`
	PacketsSent  int64     `json:"packets_sent"`
	PacketsRecv  int64     `json:"packets_recv"`
	Duration     float64   `json:"duration"`      // seconds
	Action       string    `json:"action"`        // "allow", "deny", "drop"
	SourceDevice string    `json:"source_device"` // firewall hostname
}

// Zone represents a network zone with CIDR ranges.
type Zone struct {
	ID         int64    `json:"id"`
	TenantID   int64    `json:"tenant_id"`
	Name       string   `json:"name"`
	CIDRs      []string `json:"cidrs"`
	ZoneType   string   `json:"zone_type"`   // "dmz", "internal", "guest", "management", "iot", "external"
	TrustLevel int      `json:"trust_level"` // 1-5 (1=untrusted, 5=highly trusted)
}

// IDSAlert represents an IDS/IPS alert.
type IDSAlert struct {
	Timestamp time.Time `json:"timestamp"`
	AlertID   string    `json:"alert_id"` // signature ID
	Severity  int       `json:"severity"` // 1-4
	Category  string    `json:"category"` // "attempted-recon", "web-application-attack", etc.
	Signature string    `json:"signature"`
	SrcIP     string    `json:"src_ip"`
	SrcPort   int       `json:"src_port"`
	DstIP     string    `json:"dst_ip"`
	DstPort   int       `json:"dst_port"`
	Protocol  string    `json:"protocol"`
	Action    string    `json:"action"`  // "allowed", "blocked"
	Payload   string    `json:"payload"` // base64 if binary
	Source    string    `json:"source"`  // "suricata", "snort"
}

// SegmentationIssue describes a network segmentation violation.
type SegmentationIssue struct {
	SrcZone     string `json:"src_zone"`
	DstZone     string `json:"dst_zone"`
	SrcIP       string `json:"src_ip"`
	DstIP       string `json:"dst_ip"`
	DstPort     int    `json:"dst_port"`
	Protocol    string `json:"protocol"`
	Description string `json:"description"`
	Severity    string `json:"severity"`
}

// FirewallRule represents an imported firewall rule.
type FirewallRule struct {
	ID          string `json:"id"`
	Action      string `json:"action"` // "allow", "deny"
	SrcZone     string `json:"src_zone"`
	DstZone     string `json:"dst_zone"`
	SrcAddress  string `json:"src_address"` // CIDR or "any"
	DstAddress  string `json:"dst_address"`
	DstPort     string `json:"dst_port"` // "443", "80,443", "1-1024", "any"
	Protocol    string `json:"protocol"` // "tcp", "udp", "any"
	Enabled     bool   `json:"enabled"`
	Description string `json:"description"`
}

// SegmentationRule defines an allowed or denied cross-zone traffic pattern.
type SegmentationRule struct {
	SrcZoneType  string `json:"src_zone_type"`
	DstZoneType  string `json:"dst_zone_type"`
	AllowedPorts []int  `json:"allowed_ports"`
	Deny         bool   `json:"deny"`
}
