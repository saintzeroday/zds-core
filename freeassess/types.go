// Package freeassess runs a passive-only external assessment of a domain and
// produces a structured result for the free self-serve lead-generation report.
//
// Passive-only is a hard invariant: the assessor never sends a packet to the
// target's own hosts. Every data source is either a public resolver (DNS) or a
// third party that already holds the data (Shodan, crt.sh, WHOIS registries).
// There is no port scan, no TLS dial, no HTTP GET against the target.
package freeassess

import "time"

// Severity levels (lowercase, matching the rest of zds-core).
const (
	SeverityCritical = "critical"
	SeverityHigh     = "high"
	SeverityMedium   = "medium"
	SeverityLow      = "low"
	SeverityInfo     = "info"
)

// Check names — stable identifiers used in Result.Checks and logs.
const (
	CheckDNS        = "dns"
	CheckEmail      = "email_auth"
	CheckSubdomains = "subdomains"
	CheckCerts      = "certificates"
	CheckShodan     = "shodan"
	CheckWhois      = "whois"
)

// Result is the complete structured output of a passive assessment. Every field
// is best-effort: a check that fails or times out leaves its section nil/empty
// and records the failure in Checks — the report still ships (partial is fine).
type Result struct {
	Domain     string    `json:"domain"`
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at"`

	PostureScore int    `json:"posture_score"` // 0-100, higher = better
	PostureGrade string `json:"posture_grade"` // A|B|C|D|F

	// Per-check execution status, keyed by check name.
	Checks map[string]*CheckStatus `json:"checks"`

	DNS          *DNSResult    `json:"dns,omitempty"`
	Email        *EmailResult  `json:"email,omitempty"`
	Subdomains   []Subdomain   `json:"subdomains,omitempty"`
	Certificates []CertInfo    `json:"certificates,omitempty"`
	Shodan       *ShodanResult `json:"shodan,omitempty"`
	Whois        *WhoisInfo    `json:"whois,omitempty"`

	// Findings, severity-ranked (most severe first). Synthesized from all checks.
	Findings []Finding `json:"findings"`

	// Limitations names what a passive assessment cannot see, for the report's
	// honesty section.
	Limitations []string `json:"limitations"`
}

// CheckStatus records how a single check fared.
type CheckStatus struct {
	Name     string        `json:"name"`
	OK       bool          `json:"ok"`
	Skipped  bool          `json:"skipped"`
	Error    string        `json:"error,omitempty"`
	Duration time.Duration `json:"duration_ms"`
}

// Finding is a normalized, report-ready observation.
type Finding struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	Severity    string `json:"severity"`
	Category    string `json:"category"` // email | tls | exposure | dns | hygiene
	Description string `json:"description"`
	Fix         string `json:"fix"`
	Evidence    string `json:"evidence,omitempty"`
}

// DNSResult holds resolved DNS records for the apex domain.
type DNSResult struct {
	A     []string `json:"a,omitempty"`
	MX    []string `json:"mx,omitempty"`
	NS    []string `json:"ns,omitempty"`
	TXT   []string `json:"txt,omitempty"`
	CNAME string   `json:"cname,omitempty"`
}

// EmailResult holds parsed SPF/DKIM/DMARC posture for the apex domain.
type EmailResult struct {
	SPFRecord   string   `json:"spf_record,omitempty"`
	SPFValid    bool     `json:"spf_valid"`
	SPFIssues   []string `json:"spf_issues,omitempty"`
	DKIMFound   bool     `json:"dkim_found"`
	DKIMValid   bool     `json:"dkim_valid"`
	DKIMIssues  []string `json:"dkim_issues,omitempty"`
	DMARCRecord string   `json:"dmarc_record,omitempty"`
	DMARCPolicy string   `json:"dmarc_policy,omitempty"`
	DMARCIssues []string `json:"dmarc_issues,omitempty"`
	Score       int      `json:"score"` // 0-100 from email.ScoreDomain
}

// Subdomain is a discovered subdomain and how it was found.
type Subdomain struct {
	Name   string   `json:"name"`
	IPs    []string `json:"ips,omitempty"`
	Source string   `json:"source"` // dns_enumeration | certificate_transparency
}

// CertInfo is certificate metadata sourced passively (CT logs / Shodan banners).
type CertInfo struct {
	Host           string    `json:"host,omitempty"`
	Subject        string    `json:"subject,omitempty"`
	Issuer         string    `json:"issuer,omitempty"`
	NotAfter       time.Time `json:"not_after,omitempty"`
	IsExpired      bool      `json:"is_expired"`
	IsExpiringSoon bool      `json:"is_expiring_soon"`
	IsWeakAlgo     bool      `json:"is_weak_algorithm"`
	Source         string    `json:"source"` // certificate_transparency | shodan
}

// ShodanResult aggregates Shodan host exposure across the domain's IPs.
type ShodanResult struct {
	Hosts           []HostExposure `json:"hosts"`
	TotalOpen       int            `json:"total_open_ports"`
	TotalVulns      int            `json:"total_vulns"`
	IPsQueried      int            `json:"ips_queried"`
	IPsCapped       bool           `json:"ips_capped"`       // true if fan-out hit the per-domain cap
	BudgetExhausted bool           `json:"budget_exhausted"` // true if the global daily Shodan budget was hit
}

// HostExposure is one IP's internet-visible footprint per Shodan's own scans.
type HostExposure struct {
	IP        string        `json:"ip"`
	Hostnames []string      `json:"hostnames,omitempty"`
	Org       string        `json:"org,omitempty"`
	OpenPorts []int         `json:"open_ports,omitempty"`
	Services  []HostService `json:"services,omitempty"`
	Vulns     []string      `json:"vulns,omitempty"`
	LastSeen  string        `json:"last_seen,omitempty"`
}

// HostService is a single exposed service from a Shodan banner.
type HostService struct {
	Port    int    `json:"port"`
	Product string `json:"product,omitempty"`
	Version string `json:"version,omitempty"`
}

// WhoisInfo holds registration data from a WHOIS registry lookup.
type WhoisInfo struct {
	Registrar   string    `json:"registrar,omitempty"`
	CreatedAt   time.Time `json:"created_at,omitempty"`
	ExpiresAt   time.Time `json:"expires_at,omitempty"`
	NameServers []string  `json:"name_servers,omitempty"`
	AgeDays     int       `json:"age_days,omitempty"`
}
