package enrichment

import (
	"context"
	"fmt"
	"net"
	"strings"
)

// RegisterDefaults registers all built-in enrichers on the given engine.
func RegisterDefaults(e *Engine) {
	e.RegisterEnricher("ioc_lookup", func(config map[string]string) (Enricher, error) {
		return &IOCLookupEnricher{config: config}, nil
	})
	e.RegisterEnricher("asset_context", func(config map[string]string) (Enricher, error) {
		return &AssetContextEnricher{config: config}, nil
	})
	e.RegisterEnricher("geoip", func(config map[string]string) (Enricher, error) {
		return &GeoIPEnricher{config: config}, nil
	})
	e.RegisterEnricher("dns_resolve", func(config map[string]string) (Enricher, error) {
		return &DNSResolveEnricher{config: config}, nil
	})
	e.RegisterEnricher("risk_score", func(config map[string]string) (Enricher, error) {
		return &RiskScoreEnricher{config: config}, nil
	})
	e.RegisterEnricher("tag", func(config map[string]string) (Enricher, error) {
		return &TagEnricher{config: config}, nil
	})
	e.RegisterEnricher("shodan", func(config map[string]string) (Enricher, error) {
		return NewShodanEnricher(config)
	})
}

// IOCLookupEnricher checks if any IP/domain/hash in data.Fields matches known IOCs.
type IOCLookupEnricher struct {
	config map[string]string
}

// Name returns the enricher instance name.
func (e *IOCLookupEnricher) Name() string { return "ioc_lookup" }

// Type returns the enricher type identifier.
func (e *IOCLookupEnricher) Type() string { return "ioc_lookup" }

// Enrich flags data whose IOC-relevant fields match a known-bad indicator.
func (e *IOCLookupEnricher) Enrich(_ context.Context, data *EnrichmentData) error {
	if data.Enrichments == nil {
		data.Enrichments = make(map[string]any)
	}

	// Check IOC-relevant fields
	iocFields := []string{"src_ip", "dst_ip", "domain", "hash", "url"}
	var matched bool
	for _, field := range iocFields {
		val, ok := data.Fields[field]
		if !ok {
			continue
		}
		s, ok := val.(string)
		if !ok || s == "" {
			continue
		}
		// In production this would query a real IOC database.
		// For now, check if the config has a known-bad value that matches.
		if knownBad, exists := e.config["known_bad"]; exists && s == knownBad {
			matched = true
			data.Enrichments["ioc_match"] = true
			data.Enrichments["ioc_source"] = e.config["source"]
			data.Enrichments["ioc_severity"] = e.config["severity"]
			if tags, ok := e.config["tags"]; ok {
				data.Enrichments["ioc_tags"] = tags
			}
			break
		}
	}
	if !matched {
		data.Enrichments["ioc_match"] = false
	}
	return nil
}

// AssetContextEnricher looks up asset info from data fields.
type AssetContextEnricher struct {
	config map[string]string
}

// Name returns the enricher instance name.
func (e *AssetContextEnricher) Name() string { return "asset_context" }

// Type returns the enricher type identifier.
func (e *AssetContextEnricher) Type() string { return "asset_context" }

// Enrich adds asset criticality, type, zone, and exposure context to data.
func (e *AssetContextEnricher) Enrich(_ context.Context, data *EnrichmentData) error {
	if data.Enrichments == nil {
		data.Enrichments = make(map[string]any)
	}

	// In production this would query the asset database.
	// Use config overrides for testing and static lookups.
	if v, ok := e.config["criticality"]; ok {
		data.Enrichments["asset_criticality"] = v
	} else {
		data.Enrichments["asset_criticality"] = "medium"
	}
	if v, ok := e.config["asset_type"]; ok {
		data.Enrichments["asset_type"] = v
	} else {
		data.Enrichments["asset_type"] = "unknown"
	}
	if v, ok := e.config["network_zone"]; ok {
		data.Enrichments["network_zone"] = v
	} else {
		data.Enrichments["network_zone"] = "internal"
	}
	if v, ok := e.config["is_internet_facing"]; ok && v == "true" {
		data.Enrichments["is_internet_facing"] = true
	} else {
		data.Enrichments["is_internet_facing"] = false
	}
	return nil
}

// GeoIPEnricher sets country/city from IP. Stub implementation.
type GeoIPEnricher struct {
	config map[string]string
}

// Name returns the enricher instance name.
func (e *GeoIPEnricher) Name() string { return "geoip" }

// Type returns the enricher type identifier.
func (e *GeoIPEnricher) Type() string { return "geoip" }

// Enrich adds geographic location fields derived from an IP in data.
func (e *GeoIPEnricher) Enrich(_ context.Context, data *EnrichmentData) error {
	if data.Enrichments == nil {
		data.Enrichments = make(map[string]any)
	}

	// Find an IP to look up from fields
	ipStr := ""
	for _, field := range []string{"src_ip", "dst_ip", "ip_address"} {
		if v, ok := data.Fields[field]; ok {
			if s, ok := v.(string); ok && s != "" {
				ipStr = s
				break
			}
		}
	}

	if ipStr == "" {
		data.Enrichments["geo_country"] = "unknown"
		return nil
	}

	ip := net.ParseIP(ipStr)
	if ip == nil {
		return fmt.Errorf("invalid ip address: %s", ipStr)
	}

	if isPrivateIP(ip) {
		data.Enrichments["geo_country"] = "internal"
	} else {
		// Real implementation would use MaxMind GeoIP2 database
		data.Enrichments["geo_country"] = "unknown"
	}
	return nil
}

// isPrivateIP checks if an IP is in a private/reserved range.
func isPrivateIP(ip net.IP) bool {
	privateRanges := []struct {
		network *net.IPNet
	}{
		{mustParseCIDR("10.0.0.0/8")},
		{mustParseCIDR("172.16.0.0/12")},
		{mustParseCIDR("192.168.0.0/16")},
		{mustParseCIDR("127.0.0.0/8")},
	}
	for _, r := range privateRanges {
		if r.network.Contains(ip) {
			return true
		}
	}
	return false
}

func mustParseCIDR(s string) *net.IPNet {
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		panic(err)
	}
	return n
}

// DNSResolveEnricher resolves hostname to IP or IP to hostname.
type DNSResolveEnricher struct {
	config map[string]string
}

// Name returns the enricher instance name.
func (e *DNSResolveEnricher) Name() string { return "dns_resolve" }

// Type returns the enricher type identifier.
func (e *DNSResolveEnricher) Type() string { return "dns_resolve" }

// Enrich resolves a hostname to an IP or an IP back to a hostname.
func (e *DNSResolveEnricher) Enrich(ctx context.Context, data *EnrichmentData) error {
	if data.Enrichments == nil {
		data.Enrichments = make(map[string]any)
	}

	resolver := net.DefaultResolver

	// Try hostname → IP
	if hostname, ok := data.Fields["hostname"]; ok {
		if h, ok := hostname.(string); ok && h != "" {
			addrs, err := resolver.LookupHost(ctx, h)
			if err == nil && len(addrs) > 0 {
				data.Enrichments["resolved_ip"] = addrs[0]
				return nil
			}
			// Non-fatal: DNS resolution can fail for many legitimate reasons
		}
	}

	// Try IP → hostname
	for _, field := range []string{"src_ip", "dst_ip", "ip_address"} {
		if v, ok := data.Fields[field]; ok {
			if ipStr, ok := v.(string); ok && ipStr != "" {
				names, err := resolver.LookupAddr(ctx, ipStr)
				if err == nil && len(names) > 0 {
					data.Enrichments["resolved_hostname"] = strings.TrimSuffix(names[0], ".")
					return nil
				}
			}
		}
	}

	return nil
}

// RiskScoreEnricher computes a risk score from enrichment data.
type RiskScoreEnricher struct {
	config map[string]string
}

// Name returns the enricher instance name.
func (e *RiskScoreEnricher) Name() string { return "risk_score" }

// Type returns the enricher type identifier.
func (e *RiskScoreEnricher) Type() string { return "risk_score" }

// Enrich computes a capped risk score from prior enrichment results and severity.
func (e *RiskScoreEnricher) Enrich(_ context.Context, data *EnrichmentData) error {
	if data.Enrichments == nil {
		data.Enrichments = make(map[string]any)
	}

	var score float64

	// IOC match: +30
	if match, ok := data.Enrichments["ioc_match"]; ok {
		if b, ok := match.(bool); ok && b {
			score += 30
		}
	}

	// Asset criticality critical: +25
	if crit, ok := data.Enrichments["asset_criticality"]; ok {
		if s, ok := crit.(string); ok && s == "critical" {
			score += 25
		}
	}

	// Internet facing: +15
	if facing, ok := data.Enrichments["is_internet_facing"]; ok {
		if b, ok := facing.(bool); ok && b {
			score += 15
		}
	}

	// Severity from fields
	if sev, ok := data.Fields["severity"]; ok {
		if s, ok := sev.(string); ok {
			switch s {
			case "critical":
				score += 20
			case "high":
				score += 10
			}
		}
	}

	// Cap at 100
	if score > 100 {
		score = 100
	}

	data.RiskScore = score
	return nil
}

// TagEnricher adds tags based on enrichment results.
type TagEnricher struct {
	config map[string]string
}

// Name returns the enricher instance name.
func (e *TagEnricher) Name() string { return "tag" }

// Type returns the enricher type identifier.
func (e *TagEnricher) Type() string { return "tag" }

// Enrich attaches tags to data based on prior enrichment results.
func (e *TagEnricher) Enrich(_ context.Context, data *EnrichmentData) error {
	if data.Enrichments == nil {
		data.Enrichments = make(map[string]any)
	}

	// IOC hit
	if match, ok := data.Enrichments["ioc_match"]; ok {
		if b, ok := match.(bool); ok && b {
			data.Tags = appendUnique(data.Tags, "ioc-hit")
		}
	}

	// Critical asset
	if crit, ok := data.Enrichments["asset_criticality"]; ok {
		if s, ok := crit.(string); ok && s == "critical" {
			data.Tags = appendUnique(data.Tags, "critical-asset")
		}
	}

	// Internet facing
	if facing, ok := data.Enrichments["is_internet_facing"]; ok {
		if b, ok := facing.(bool); ok && b {
			data.Tags = appendUnique(data.Tags, "internet-facing")
		}
	}

	return nil
}

func appendUnique(slice []string, val string) []string {
	for _, s := range slice {
		if s == val {
			return slice
		}
	}
	return append(slice, val)
}
