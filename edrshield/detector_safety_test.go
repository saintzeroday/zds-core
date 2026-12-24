package edrshield

import (
	"strings"
	"testing"
)

func TestSilencingReachabilityEvidence(t *testing.T) {
	for _, tt := range []struct {
		reachable string
		wantAlert bool
		unknown   bool
	}{
		{reachable: "true", wantAlert: true},
		{reachable: " YES ", wantAlert: true},
		{reachable: "1", wantAlert: true},
		{reachable: "", wantAlert: true, unknown: true},
		{reachable: "maybe", wantAlert: true, unknown: true},
		{reachable: "false"},
		{reachable: " NO "},
		{reachable: "0"},
	} {
		t.Run(tt.reachable, func(t *testing.T) {
			metadata := map[string]string{"status": "inactive", "previous_status": "active"}
			if tt.reachable != "" {
				metadata["host_reachable"] = tt.reachable
			}
			var alert *ShieldAlert
			for _, got := range NewDetector().RecordEvent(&ShieldEvent{
				TenantID: 1, AssetID: "host1", Hostname: "WS-01", Category: CategoryAgentHealth, Metadata: metadata,
			}) {
				if got.ThreatType == ThreatEDRSilencing {
					alert = got
				}
			}
			if (alert != nil) != tt.wantAlert {
				t.Fatalf("silencing alert = %v, want present %v", alert, tt.wantAlert)
			}
			if alert != nil {
				if strings.Contains(alert.Description, "unknown") != tt.unknown || strings.Contains(strings.Join(alert.Evidence, " "), "unknown") != tt.unknown {
					t.Errorf("reachability certainty misstated: %s / %v", alert.Description, alert.Evidence)
				}
			}
		})
	}
	for _, metadata := range []map[string]string{nil, {"status": "inactive"}, {"status": "active", "previous_status": "inactive"}} {
		if alert := detectEDRSilencing(NewDetector(), &ShieldEvent{Category: CategoryAgentHealth, Metadata: metadata}); alert != nil {
			t.Error("reachability uncertainty triggered silencing without an active->inactive transition")
		}
	}
}

func TestAgentDowngradeNumericOrdering(t *testing.T) {
	for _, tt := range []struct {
		name     string
		baseline string
		current  string
		want     bool
	}{
		{name: "decade downgrade", baseline: "4.10.0", current: "4.9.0", want: true},
		{name: "decade upgrade", baseline: "4.9.0", current: "4.10.0"},
		{name: "windows rollback", baseline: "10.0.20348.2849", current: "10.0.19041.1", want: true},
		{name: "zero padded fixture format", baseline: "7.04.17603", current: "7.4.17602", want: true},
		{name: "same version", baseline: "7.0.0", current: "7.0.0"},
		{name: "equivalent omitted zeros", baseline: "7.1.0", current: "7.1"},
		{name: "unsupported suffix not ordered", baseline: "7.1.0-beta", current: "7.1.0-alpha"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d := NewDetector()
			d.RecordEvent(&ShieldEvent{TenantID: 1, AssetID: "host1", Category: CategoryAgentHealth,
				Metadata: map[string]string{"status": "active", "agent_version": tt.baseline}})
			alerts := d.RecordEvent(&ShieldEvent{TenantID: 1, AssetID: "host1", Category: CategoryAgentHealth,
				Metadata: map[string]string{"status": "active", "agent_version": tt.current}})
			found := false
			for _, alert := range alerts {
				if alert.ThreatType == ThreatAgentDowngrade {
					found = true
				}
			}
			if found != tt.want {
				t.Errorf("downgrade %s -> %s alert = %v, want %v", tt.baseline, tt.current, found, tt.want)
			}
		})
	}
}

func TestCompareAgentVersions(t *testing.T) {
	for _, tt := range []struct {
		a, b       string
		order      int
		comparable bool
	}{
		{a: "4.9", b: "4.10", order: -1, comparable: true},
		{a: "4.10", b: "4.9", order: 1, comparable: true},
		{a: "0007.01", b: "7.1.0", comparable: true},
		{a: "1.99999999999999999999", b: "1.100000000000000000000", order: -1, comparable: true},
		{a: "1.100000000000000000000", b: "1.99999999999999999999", order: 1, comparable: true},
		{a: "", b: "1"},
		{a: "1..2", b: "1.2"},
		{a: "1.2-beta", b: "1.2"},
		{a: "1.2", b: "1.2-beta"},
		{a: "v1.2", b: "1.2"},
		{a: "-1", b: "1"},
		{a: "1.2.", b: "1.2"},
	} {
		order, comparable := compareAgentVersions(tt.a, tt.b)
		if order != tt.order || comparable != tt.comparable {
			t.Errorf("compareAgentVersions(%q, %q) = (%d, %v), want (%d, %v)", tt.a, tt.b, order, comparable, tt.order, tt.comparable)
		}
	}
}
