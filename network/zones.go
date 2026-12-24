package network

import (
	"fmt"
	"net"
	"sort"
)

// IPInZone checks if the given IP falls within any of the zone's CIDRs.
func IPInZone(ip string, zone Zone) bool {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}

	for _, cidr := range zone.CIDRs {
		_, network, err := net.ParseCIDR(cidr)
		if err != nil {
			continue
		}
		if network.Contains(parsed) {
			return true
		}
	}
	return false
}

// FindZone returns the first zone that contains the given IP, or nil.
func FindZone(ip string, zones []Zone) *Zone {
	for i := range zones {
		if IPInZone(ip, zones[i]) {
			return &zones[i]
		}
	}
	return nil
}

// defaultDenyRules returns the built-in segmentation deny rules.
func defaultDenyRules() []SegmentationRule {
	return []SegmentationRule{
		{SrcZoneType: "guest", DstZoneType: "management", Deny: true},
		{SrcZoneType: "iot", DstZoneType: "internal", Deny: true},
		{SrcZoneType: "external", DstZoneType: "internal", Deny: true},
	}
}

// AnalyzeSegmentation checks flows against zone definitions and segmentation rules.
// It returns any flows that violate the rules. Default deny rules are always applied
// in addition to any user-provided rules.
func AnalyzeSegmentation(flows []FlowRecord, zones []Zone, rules []SegmentationRule) []SegmentationIssue {
	allRules := append(defaultDenyRules(), rules...)
	var issues []SegmentationIssue

	for _, flow := range flows {
		srcZone := FindZone(flow.SrcIP, zones)
		dstZone := FindZone(flow.DstIP, zones)
		if srcZone == nil || dstZone == nil {
			continue
		}
		if srcZone.ZoneType == dstZone.ZoneType {
			continue // same zone type, skip
		}

		for _, rule := range allRules {
			if !rule.Deny {
				continue
			}
			if rule.SrcZoneType != srcZone.ZoneType || rule.DstZoneType != dstZone.ZoneType {
				continue
			}

			// Check if this flow is on an allowed port exception
			if len(rule.AllowedPorts) > 0 && portAllowed(flow.DstPort, rule.AllowedPorts) {
				continue
			}

			severity := classifyViolationSeverity(srcZone, dstZone)
			issues = append(issues, SegmentationIssue{
				SrcZone:  srcZone.Name,
				DstZone:  dstZone.Name,
				SrcIP:    flow.SrcIP,
				DstIP:    flow.DstIP,
				DstPort:  flow.DstPort,
				Protocol: flow.Protocol,
				Description: fmt.Sprintf("traffic from %s (%s) to %s (%s) on port %d/%s violates segmentation policy",
					srcZone.Name, srcZone.ZoneType, dstZone.Name, dstZone.ZoneType, flow.DstPort, flow.Protocol),
				Severity: severity,
			})
			break // one issue per flow
		}
	}

	// Sort by severity (high first)
	sort.Slice(issues, func(i, j int) bool {
		return severityRank(issues[i].Severity) > severityRank(issues[j].Severity)
	})

	return issues
}

// portAllowed checks if a port is in the allowed list.
func portAllowed(port int, allowed []int) bool {
	for _, p := range allowed {
		if p == port {
			return true
		}
	}
	return false
}

// classifyViolationSeverity determines severity based on zone trust levels.
func classifyViolationSeverity(src, dst *Zone) string {
	diff := dst.TrustLevel - src.TrustLevel
	if diff >= 3 {
		return "critical"
	}
	if diff >= 2 {
		return "high"
	}
	if diff >= 1 {
		return "medium"
	}
	return "low"
}

// severityRank returns a numeric rank for sorting.
func severityRank(s string) int {
	switch s {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}
