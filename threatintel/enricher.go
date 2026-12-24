package threatintel

import (
	"github.com/saintzeroday/zds-core/store"
)

// Threat score weights for different IOC match types.
// The scoring model weights C2 IPs and exploited CVEs highest because they
// indicate active exploitation. The total score is capped at 100.
const (
	scoreC2IP         = 30  // command-and-control IP match
	scoreMalwareHash  = 25  // known malware file hash
	scoreMaliciousURL = 20  // malicious URL
	scoreMalDomain    = 15  // malicious domain
	scoreExploitedCVE = 25  // CVE known to be exploited in the wild
	scoreOther        = 10  // other IOC type match
	scoreMax          = 100 // maximum composite threat score
)

// Enricher performs threat intelligence enrichment on findings.
type Enricher struct {
	db *store.DB
}

// NewEnricher creates a new Enricher backed by the given store.
func NewEnricher(db *store.DB) *Enricher {
	return &Enricher{db: db}
}

// EnrichFinding checks a finding's CVE, IP, and domains against the IOC
// database and returns a scored enrichment result.
func (e *Enricher) EnrichFinding(tenantID, findingID int64, cveID, assetIP string, domains []string) (*EnrichmentResult, error) {
	matcher := NewMatcher(e.db)
	result := &EnrichmentResult{
		FindingID: findingID,
	}

	// Match CVE.
	if cveID != "" {
		matches, err := matcher.Match(tenantID, IOCTypeCVE, cveID)
		if err != nil {
			return nil, err
		}
		result.MatchingIOCs = append(result.MatchingIOCs, matches...)
	}

	// Match asset IP.
	if assetIP != "" {
		matches, err := matcher.Match(tenantID, IOCTypeIP, assetIP)
		if err != nil {
			return nil, err
		}
		result.MatchingIOCs = append(result.MatchingIOCs, matches...)
	}

	// Match domains.
	if len(domains) > 0 {
		matches, err := matcher.MatchDomains(tenantID, domains)
		if err != nil {
			return nil, err
		}
		result.MatchingIOCs = append(result.MatchingIOCs, matches...)
	}

	// Collect threat actors from all matching IOCs.
	actorSeen := make(map[string]bool)
	for _, ioc := range result.MatchingIOCs {
		for _, actor := range ioc.ThreatActors {
			if !actorSeen[actor] {
				actorSeen[actor] = true
				result.ThreatActors = append(result.ThreatActors, actor)
			}
		}
	}

	// Compute weighted threat score.
	result.ThreatScore = computeThreatScore(result.MatchingIOCs)

	return result, nil
}

// computeThreatScore calculates a weighted threat score (0-100) based on IOC matches.
func computeThreatScore(iocs []IOCEntry) int {
	score := 0
	for _, ioc := range iocs {
		switch ioc.Type {
		case IOCTypeIP:
			score += scoreC2IP
		case IOCTypeHashMD5, IOCTypeHashSHA1, IOCTypeHashSHA256:
			score += scoreMalwareHash
		case IOCTypeURL:
			score += scoreMaliciousURL
		case IOCTypeDomain:
			score += scoreMalDomain
		case IOCTypeCVE:
			score += scoreExploitedCVE
		default:
			score += scoreOther
		}
	}
	if score > scoreMax {
		score = scoreMax
	}
	return score
}
