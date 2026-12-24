// Package threatintel provides threat intelligence feed management, IOC matching,
// enrichment, and text extraction.
//
// The package is organized into four main components:
//   - Poller: background daemon that fetches enabled feeds on a schedule and upserts IOCs
//   - Matcher: looks up IOCs by type and value against the threat_iocs table
//   - Enricher: correlates findings against IOC database and computes weighted threat scores
//   - Parser (ExtractIOCsFromText): regex-based extraction of IPs, domains, hashes, URLs, CVEs
//     from freeform text, with deduplication and common-domain filtering
//
// Supported feed formats: TAXII, STIX 2.x JSON bundles, MISP, OTX, CSV, RSS,
// and plain IP lists. Unknown formats fall back to regex-based text extraction.
//
// IOC types: ip, domain, url, hash_md5, hash_sha1, hash_sha256, filename, email, cve
package threatintel

import "time"

// Feed type constants.
const (
	FeedTypeTAXII    = "taxii"
	FeedTypeSTIXFile = "stix_file"
	FeedTypeMISP     = "misp"
	FeedTypeOTX      = "otx"
	FeedTypeJSON     = "json"
	FeedTypeCSV      = "csv"
	FeedTypeRSS      = "rss"
	FeedTypeIPList   = "ip_list"
)

// IOC type constants.
const (
	IOCTypeIP       = "ip"
	IOCTypeDomain   = "domain"
	IOCTypeURL      = "url"
	IOCTypeHashMD5  = "hash_md5"
	IOCTypeHashSHA1 = "hash_sha1"
	IOCTypeHashSHA256 = "hash_sha256"
	IOCTypeFilename = "filename"
	IOCTypeEmail    = "email"
	IOCTypeCVE      = "cve"
)

// ThreatFeed represents a configured threat intelligence feed source.
type ThreatFeed struct {
	ID                  int64      `json:"id"`
	TenantID            int64      `json:"tenant_id"`
	Name                string     `json:"name"`
	FeedType            string     `json:"feed_type"`
	URL                 string     `json:"url"`
	Enabled             bool       `json:"enabled"`
	PollIntervalMinutes int        `json:"poll_interval_minutes"`
	LastPollAt          *time.Time `json:"last_poll_at,omitempty"`
	IOCCount            int        `json:"ioc_count"`
	Description         string     `json:"description"`
}

// IOCEntry represents an indicator of compromise from a threat intelligence feed.
type IOCEntry struct {
	ID           int64     `json:"id"`
	TenantID     int64     `json:"tenant_id"`
	Type         string    `json:"type"`
	Value        string    `json:"value"`
	Source       string    `json:"source"`
	Severity     string    `json:"severity"`
	FirstSeen    time.Time `json:"first_seen"`
	LastSeen     time.Time `json:"last_seen"`
	Tags         []string  `json:"tags"`
	ThreatActors []string  `json:"threat_actors"`
	Campaigns    []string  `json:"campaigns"`
	Confidence   float64   `json:"confidence"`
	Active       bool      `json:"active"`
	Description  string    `json:"description"`
}

// EnrichmentResult contains threat intelligence enrichment data for a finding.
type EnrichmentResult struct {
	FindingID    int64      `json:"finding_id"`
	MatchingIOCs []IOCEntry `json:"matching_iocs"`
	ThreatActors []string   `json:"threat_actors"`
	Techniques   []string   `json:"techniques"`
	ThreatScore  int        `json:"threat_score"`
}

// FeedQuality contains quality metrics for a threat feed.
type FeedQuality struct {
	FeedID       int64   `json:"feed_id"`
	TotalIOCs    int     `json:"total_iocs"`
	UniqueIOCs   int     `json:"unique_iocs"`
	FreshPercent float64 `json:"fresh_percent"`
	OverlapRatio float64 `json:"overlap_ratio"`
	Score        int     `json:"score"`
}
