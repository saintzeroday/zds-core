// Package shadowai governs commercial AI tools (ChatGPT, Claude, Ollama, etc.)
// in use across an organization's assets. It is distinct from package
// shadowbuilder, which governs employee-built apps wired to prod; shadowai only
// catalogs and risk-scores third-party AI software, services, and endpoints.
//
// Flow: agent/scanner data (installed software, running processes/services, open
// ports) is matched against the AI tool catalog (DefaultCatalog) by a Detector,
// producing Discovery records. Policies then set each discovery's status
// (approved/unauthorized) and feed ScoreDiscovery to compute a 0-100 risk score.
//
// Entry points: NewDetector, Detector.MatchSoftware/MatchProcesses/MatchServices/
// MatchPorts (one per detection source), Detector.ApplyPolicies, Detector.ScoreDiscovery.
// Core types live in types.go; the built-in signature catalog in catalog.go.
//
// Callers: the discover/scan pipeline and the AI-governance dashboard rollups.
//
// Where to look if it breaks: catalog.go for signature regexes/ports (a bad
// pattern silently compiles-or-skips in NewDetectorWithCatalog), detector.go for
// match/score logic, ApplyPolicies for status precedence (specific tool over category).
package shadowai

import (
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/saintzeroday/zds-core/agent"
	"github.com/saintzeroday/zds-core/model"
)

// Detector matches system inventory data against the AI tool catalog.
// Concurrency: catalog and compiled patterns are read-only after construction;
// the RWMutex guards against a future hot-reload path, not the current code.
//
// Invariant: a Discovery's CatalogID is the catalog slice index plus one
// (1-based), so GetCatalogEntry/ApplyPolicies recover the entry via CatalogID-1.
type Detector struct {
	mu       sync.RWMutex
	catalog  []CatalogEntry
	compiled map[int][]*regexp.Regexp // catalog index -> compiled software patterns
}

// NewDetector creates a detector with the default catalog.
func NewDetector() *Detector {
	return NewDetectorWithCatalog(DefaultCatalog())
}

// NewDetectorWithCatalog creates a detector with a custom catalog.
func NewDetectorWithCatalog(catalog []CatalogEntry) *Detector {
	d := &Detector{
		catalog:  catalog,
		compiled: make(map[int][]*regexp.Regexp),
	}
	for i, entry := range catalog {
		var patterns []*regexp.Regexp
		for _, p := range entry.SoftwarePatterns {
			if re, err := regexp.Compile(p); err == nil {
				patterns = append(patterns, re)
			}
		}
		d.compiled[i] = patterns
	}
	return d
}

// MatchSoftware checks installed software against the catalog.
func (d *Detector) MatchSoftware(software []model.Software, assetID int64, hostname, ip string) []*Discovery {
	d.mu.RLock()
	defer d.mu.RUnlock()

	now := time.Now()
	var discoveries []*Discovery

	for _, sw := range software {
		for i, entry := range d.catalog {
			for _, re := range d.compiled[i] {
				if re.MatchString(sw.Name) {
					discoveries = append(discoveries, &Discovery{
						TenantID:  sw.TenantID,
						AssetID:   assetID,
						CatalogID: int64(i + 1),
						ToolName:  entry.Name,
						Category:  entry.Category,
						Source:    SourceSoftwareInventory,
						Evidence:  fmt.Sprintf("installed software: %s %s", sw.Name, sw.Version),
						Status:    StatusPendingReview,
						Hostname:  hostname,
						IPAddress: ip,
						FirstSeen: now,
						LastSeen:  now,
					})
					break
				}
			}
		}
	}
	return discoveries
}

// MatchProcesses checks running processes (from open port data) against catalog.
func (d *Detector) MatchProcesses(ports []agent.OpenPort, assetID int64, hostname, ip string) []*Discovery {
	d.mu.RLock()
	defer d.mu.RUnlock()

	now := time.Now()
	var discoveries []*Discovery
	seen := make(map[int]bool)

	for _, port := range ports {
		if port.Process == "" {
			continue
		}
		procLower := strings.ToLower(port.Process)
		for i, entry := range d.catalog {
			if seen[i] {
				continue
			}
			for _, pname := range entry.ProcessNames {
				if strings.ToLower(pname) == procLower {
					seen[i] = true
					discoveries = append(discoveries, &Discovery{
						AssetID:   assetID,
						CatalogID: int64(i + 1),
						ToolName:  entry.Name,
						Category:  entry.Category,
						Source:    SourceRunningProcess,
						Evidence:  fmt.Sprintf("running process: %s (port %d)", port.Process, port.Port),
						Status:    StatusPendingReview,
						Hostname:  hostname,
						IPAddress: ip,
						FirstSeen: now,
						LastSeen:  now,
					})
					break
				}
			}
		}
	}
	return discoveries
}

// MatchServices checks running services against catalog process names.
func (d *Detector) MatchServices(services []agent.ServiceInfo, assetID int64, hostname, ip string) []*Discovery {
	d.mu.RLock()
	defer d.mu.RUnlock()

	now := time.Now()
	var discoveries []*Discovery
	seen := make(map[int]bool)

	for _, svc := range services {
		if svc.Status != "running" {
			continue
		}
		nameLower := strings.ToLower(svc.Name)
		displayLower := strings.ToLower(svc.DisplayName)
		for i, entry := range d.catalog {
			if seen[i] {
				continue
			}
			for _, pname := range entry.ProcessNames {
				pLower := strings.ToLower(pname)
				if nameLower == pLower || strings.Contains(displayLower, pLower) {
					seen[i] = true
					discoveries = append(discoveries, &Discovery{
						AssetID:   assetID,
						CatalogID: int64(i + 1),
						ToolName:  entry.Name,
						Category:  entry.Category,
						Source:    SourceRunningService,
						Evidence:  fmt.Sprintf("running service: %s (%s)", svc.DisplayName, svc.Name),
						Status:    StatusPendingReview,
						Hostname:  hostname,
						IPAddress: ip,
						FirstSeen: now,
						LastSeen:  now,
					})
					break
				}
			}
			// Also check software patterns against service display name
			if !seen[i] {
				for _, re := range d.compiled[i] {
					if re.MatchString(svc.DisplayName) || re.MatchString(svc.Name) {
						seen[i] = true
						discoveries = append(discoveries, &Discovery{
							AssetID:   assetID,
							CatalogID: int64(i + 1),
							ToolName:  entry.Name,
							Category:  entry.Category,
							Source:    SourceRunningService,
							Evidence:  fmt.Sprintf("running service: %s (%s)", svc.DisplayName, svc.Name),
							Status:    StatusPendingReview,
							Hostname:  hostname,
							IPAddress: ip,
							FirstSeen: now,
							LastSeen:  now,
						})
						break
					}
				}
			}
		}
	}
	return discoveries
}

// MatchPorts checks open ports against catalog default ports.
func (d *Detector) MatchPorts(ports []agent.OpenPort, assetID int64, hostname, ip string) []*Discovery {
	d.mu.RLock()
	defer d.mu.RUnlock()

	now := time.Now()
	var discoveries []*Discovery
	seen := make(map[int]bool)

	for _, port := range ports {
		for i, entry := range d.catalog {
			if seen[i] {
				continue
			}
			for _, dp := range entry.DefaultPorts {
				if port.Port == dp {
					seen[i] = true
					discoveries = append(discoveries, &Discovery{
						AssetID:   assetID,
						CatalogID: int64(i + 1),
						ToolName:  entry.Name,
						Category:  entry.Category,
						Source:    SourceOpenPort,
						Evidence:  fmt.Sprintf("open port %d/%s (default for %s)", port.Port, port.Protocol, entry.Name),
						Status:    StatusPendingReview,
						Hostname:  hostname,
						IPAddress: ip,
						FirstSeen: now,
						LastSeen:  now,
					})
					break
				}
			}
		}
	}
	return discoveries
}

// ScoreDiscovery calculates a risk score for a discovery.
func (d *Detector) ScoreDiscovery(disc *Discovery, entry *CatalogEntry, policy *Policy) int {
	score := 0

	// Base score for unauthorized tools
	if policy == nil || policy.Action != "approve" {
		score += 30
	}

	if entry.DataCapable {
		score += 20
	}
	if entry.CloudBased {
		score += 15
	}
	if !entry.EnterpriseAvail {
		score += 10
	}

	// Local LLMs are slightly less risky (data stays local)
	if entry.Category == CategoryLocalLLM {
		score -= 10
	}

	// Blocked but still running = very bad
	if policy != nil && policy.Action == "block" {
		score += 25
	}

	// Policy risk override
	if policy != nil && policy.RiskOverride > 0 {
		score = policy.RiskOverride
	}

	if score > 100 {
		score = 100
	}
	if score < 0 {
		score = 0
	}

	return score
}

// ApplyPolicies updates discovery statuses and scores based on policies.
func (d *Detector) ApplyPolicies(discoveries []*Discovery, policies []Policy) []*Discovery {
	d.mu.RLock()
	defer d.mu.RUnlock()

	// Build lookup maps
	byCatalogID := make(map[int64]*Policy)
	byCategory := make(map[string]*Policy)
	for i := range policies {
		p := &policies[i]
		if p.CatalogID > 0 {
			byCatalogID[p.CatalogID] = p
		} else if p.Category != "" {
			byCategory[p.Category] = p
		}
	}

	for _, disc := range discoveries {
		var matchedPolicy *Policy

		// Specific tool policy takes precedence over category
		if p, ok := byCatalogID[disc.CatalogID]; ok {
			matchedPolicy = p
		} else if p, ok := byCategory[disc.Category]; ok {
			matchedPolicy = p
		}

		if matchedPolicy != nil {
			switch matchedPolicy.Action {
			case "approve":
				disc.Status = StatusApproved
			case "block":
				disc.Status = StatusUnauthorized
			}
		}

		// Score with catalog entry context
		catIdx := int(disc.CatalogID - 1)
		if catIdx >= 0 && catIdx < len(d.catalog) {
			disc.RiskScore = d.ScoreDiscovery(disc, &d.catalog[catIdx], matchedPolicy)
		}
	}

	return discoveries
}

// GetCatalogEntry returns a catalog entry by its 1-based ID.
func (d *Detector) GetCatalogEntry(catalogID int64) *CatalogEntry {
	d.mu.RLock()
	defer d.mu.RUnlock()

	idx := int(catalogID - 1)
	if idx < 0 || idx >= len(d.catalog) {
		return nil
	}
	entry := d.catalog[idx]
	return &entry
}
