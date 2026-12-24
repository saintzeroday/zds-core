package model

import "time"

// IOC represents an Indicator of Compromise stored in the threat intel database.
type IOC struct {
	ID        int64     `json:"id"`
	Type      string    `json:"type"`       // "ip", "domain", "hash", "url"
	Value     string    `json:"value"`      // the indicator value
	Source    string    `json:"source"`     // "unit42", "mandiant", "talos", "dfir", "spamhaus", "dshield", "tor-exit"
	Severity  string    `json:"severity"`   // "info", "low", "medium", "high", "critical"
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	Tags      string    `json:"tags"`       // comma-separated tags
	Active    bool      `json:"active"`
}

// IOCMatch represents a finding that matched an IOC indicator.
type IOCMatch struct {
	FindingID int64  `json:"finding_id"`
	AssetID   int64  `json:"asset_id"`
	AssetIP   string `json:"asset_ip"`
	IOC       IOC    `json:"ioc"`
	MatchType string `json:"match_type"` // "ip", "cve", "domain"
}

// SLABreach represents a finding that has exceeded its SLA remediation window.
type SLABreach struct {
	FindingID    int64  `json:"finding_id"`
	Title        string `json:"title"`
	Severity     string `json:"severity"`
	DiscoveredAt string `json:"discovered_at"`
	DaysOpen     int    `json:"days_open"`
	SLADays      int    `json:"sla_days"`
	OverdueBy    int    `json:"overdue_by"`
}
