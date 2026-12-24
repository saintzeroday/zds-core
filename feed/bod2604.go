package feed

import (
	"strings"
	"time"

	"github.com/saintzeroday/zds-core/model"
)

// BOD2604Status captures remediation urgency under CISA Binding Operational
// Directive 26-04 and end-of-support (EOS) edge-device enforcement:
// internet-facing edge appliances with CISA KEV vulnerabilities carry a 72-hour
// (3-day) remediation window instead of standard multi-week KEV due dates.
type BOD2604Status struct {
	Applicable     bool      `json:"applicable"`
	IsEdgeDevice   bool      `json:"is_edge_device"`
	IsEOSCritical  bool      `json:"is_eos_critical"`
	SLADeadline    time.Time `json:"sla_deadline,omitempty"`
	HoursRemaining float64   `json:"hours_remaining"`
	Overdue        bool      `json:"overdue"`
	Priority       string    `json:"priority"` // "critical_72h", "eos_replace", "kev_standard", "normal"
}

var edgeProductKeywords = []string{
	"vpn", "firewall", "fortigate", "fortios", "palo alto", "pan-os", "globalprotect",
	"ivanti", "pulse connect", "netscaler", "citrix", "f5", "big-ip", "cisco asa",
	"cisco ftd", "ios xe", "juniper", "sonicwall", "sophos", "watchguard", "pfsense",
	"opnsense", "load balancer", "gateway", "edge", "router", "ssl-vpn", "reverse proxy",
}

// IsEdgeAsset reports whether an asset's context/product indicates an
// internet-facing perimeter or network edge appliance.
func IsEdgeAsset(assetContext, assetProduct string) bool {
	if strings.EqualFold(strings.TrimSpace(assetContext), "external") {
		return true
	}
	low := strings.ToLower(assetProduct)
	for _, kw := range edgeProductKeywords {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

// ClassifyBOD2604 evaluates a vulnerability/asset pair against BOD 26-04 72-hour
// edge KEV timelines and end-of-support perimeter hardware priority.
func ClassifyBOD2604(vuln model.Vulnerability, assetContext, assetProduct string, isEOS bool, now time.Time) BOD2604Status {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	edge := IsEdgeAsset(assetContext, assetProduct)
	st := BOD2604Status{
		IsEdgeDevice: edge,
		Priority:     "normal",
	}

	if edge && isEOS {
		st.Applicable = true
		st.IsEOSCritical = true
		st.Priority = "eos_replace"
		st.Overdue = true
		return st
	}

	if !vuln.InKEV {
		return st
	}

	st.Applicable = true
	if edge {
		baseTime := now
		if vuln.KEVDateAdded != "" {
			if parsed, err := time.Parse("2006-01-02", vuln.KEVDateAdded); err == nil {
				baseTime = parsed.UTC()
			}
		}
		st.SLADeadline = baseTime.Add(72 * time.Hour)
		st.HoursRemaining = st.SLADeadline.Sub(now).Hours()
		st.Overdue = now.After(st.SLADeadline)
		st.Priority = "critical_72h"
		return st
	}

	st.Priority = "kev_standard"
	if vuln.KEVDueDate != "" {
		if parsed, err := time.Parse("2006-01-02", vuln.KEVDueDate); err == nil {
			st.SLADeadline = parsed.UTC().Add(24 * time.Hour)
			st.HoursRemaining = st.SLADeadline.Sub(now).Hours()
			st.Overdue = now.After(st.SLADeadline)
		}
	}
	return st
}
