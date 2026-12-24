// Package easm implements External Attack Surface Management -- discovering,
// cataloging, and risk-scoring an organization's internet-facing assets.
//
// The package provides three main capabilities:
//   - Discovery: DNS subdomain enumeration, certificate transparency (crt.sh),
//     and TCP port scanning to find externally-visible assets
//   - Risk scoring: weighted scoring engine that evaluates expired certs, weak TLS,
//     known vulnerable services, exposed database/admin ports, and shadow IT
//   - Certificate analysis: tracking expiry, weak signing algorithms (SHA1/MD5)
//
// Risk score ranges: 0-20 = info, 21-40 = low, 41-60 = medium, 61-80 = high, 81+ = critical
//
// FullDiscovery() orchestrates the complete pipeline:
//   DNS enumeration -> cert transparency -> collect unique IPs -> port scan -> create assets
package easm

import "time"

// Asset type constants.
const (
	AssetSubdomain      = "subdomain"
	AssetIPAddress      = "ip_address"
	AssetCertificate    = "certificate"
	AssetWebApplication = "web_application"
	AssetAPIEndpoint    = "api_endpoint"
	AssetMailServer     = "mail_server"
	AssetOpenPort       = "open_port"
)

// Discovery source constants.
const (
	SourceDNSEnumeration          = "dns_enumeration"
	SourceCertificateTransparency = "certificate_transparency"
	SourcePortScan                = "port_scan"
	SourceWebCrawl                = "web_crawl"
	SourceManual                  = "manual"
	SourcePassiveDNS              = "passive_dns"
	SourceShodanEnrichment        = "shodan_enrichment"
)

// Risk level constants.
const (
	RiskCritical = "critical"
	RiskHigh     = "high"
	RiskMedium   = "medium"
	RiskLow      = "low"
	RiskInfo     = "info"
)

// ExternalAsset represents an externally-visible asset discovered by EASM.
type ExternalAsset struct {
	ID                    int64      `json:"id"`
	TenantID              int64      `json:"tenant_id"`
	Type                  string     `json:"type"`
	Value                 string     `json:"value"`
	Hostname              string     `json:"hostname"`
	IPAddress             string     `json:"ip_address"`
	Port                  int        `json:"port"`
	Protocol              string     `json:"protocol"`
	Service               string     `json:"service"`
	Version               string     `json:"version"`
	Source                string     `json:"source"`
	RiskLevel             string     `json:"risk_level"`
	RiskScore             int        `json:"risk_score"`
	RiskFactors           []string   `json:"risk_factors"`
	FirstSeen             time.Time  `json:"first_seen"`
	LastSeen              time.Time  `json:"last_seen"`
	IsNew                 bool       `json:"is_new"`
	LinkedInternalAssetID int64      `json:"linked_internal_asset_id"`
	TLSVersion            string     `json:"tls_version"`
	CertExpiry            *time.Time `json:"cert_expiry"`
	Tags                  []string   `json:"tags"`
	ShodanData            string     `json:"shodan_data,omitempty"` // raw Shodan JSON enrichment
}

// Certificate represents a TLS certificate discovered during EASM scanning.
type Certificate struct {
	ID             int64     `json:"id"`
	TenantID       int64     `json:"tenant_id"`
	Subject        string    `json:"subject"`
	Issuer         string    `json:"issuer"`
	SANs           []string  `json:"sans"`
	NotBefore      time.Time `json:"not_before"`
	NotAfter       time.Time `json:"not_after"`
	SerialNumber   string    `json:"serial_number"`
	IsExpired      bool      `json:"is_expired"`
	IsExpiringSoon bool      `json:"is_expiring_soon"`
	IsWeakAlgorithm bool    `json:"is_weak_algorithm"`
	Source         string    `json:"source"`
	DiscoveredAt   time.Time `json:"discovered_at"`
}

// SubdomainRecord represents a DNS subdomain record.
type SubdomainRecord struct {
	ID         int64     `json:"id"`
	TenantID   int64     `json:"tenant_id"`
	Domain     string    `json:"domain"`
	Subdomain  string    `json:"subdomain"`
	RecordType string    `json:"record_type"`
	Value      string    `json:"value"`
	Source     string    `json:"source"`
	IsActive   bool      `json:"is_active"`
	FirstSeen  time.Time `json:"first_seen"`
	LastSeen   time.Time `json:"last_seen"`
}

// ScanResult holds the output of an EASM discovery scan.
type ScanResult struct {
	ID        int64     `json:"id"`
	TenantID  int64     `json:"tenant_id"`
	ScanType  string    `json:"scan_type"`
	Target    string    `json:"target"`
	Status    string    `json:"status"`
	Assets    int       `json:"assets_found"`
	Certs     int       `json:"certs_found"`
	Subs      int       `json:"subdomains_found"`
	StartedAt time.Time `json:"started_at"`
	EndedAt   time.Time `json:"ended_at"`
}

// AttackSurfaceStats holds dashboard metrics for the external attack surface.
type AttackSurfaceStats struct {
	TotalAssets    int `json:"total_assets"`
	NewAssets      int `json:"new_assets"`
	CriticalRisk   int `json:"critical_risk"`
	HighRisk       int `json:"high_risk"`
	MediumRisk     int `json:"medium_risk"`
	LowRisk        int `json:"low_risk"`
	InfoRisk       int `json:"info_risk"`
	TotalCerts     int `json:"total_certs"`
	ExpiredCerts   int `json:"expired_certs"`
	ExpiringSoon   int `json:"expiring_soon"`
	TotalSubdomains int `json:"total_subdomains"`
}
