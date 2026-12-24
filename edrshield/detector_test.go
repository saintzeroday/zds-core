package edrshield

import (
	"fmt"
	"testing"
	"time"
)

func TestDetectBYOVDLoad(t *testing.T) {
	d := NewDetector()
	d.LoadLOLDrivers([]LOLDriver{
		{SHA256: "abc123def456", FileName: "RTCore64.sys", Category: "vulnerable"},
	})

	tests := []struct {
		name      string
		event     *ShieldEvent
		wantAlert bool
		wantType  string
	}{
		{
			name: "matching driver hash",
			event: &ShieldEvent{
				TenantID:   1,
				AssetID:    "host1",
				Hostname:   "WORKSTATION-01",
				Category:   CategoryDriverLoad,
				DriverHash: "abc123def456",
				Timestamp:  time.Now(),
			},
			wantAlert: true,
			wantType:  ThreatBYOVDLoad,
		},
		{
			name: "unknown driver hash",
			event: &ShieldEvent{
				TenantID:   1,
				AssetID:    "host1",
				Hostname:   "WORKSTATION-01",
				Category:   CategoryDriverLoad,
				DriverHash: "unknown_hash",
				Timestamp:  time.Now(),
			},
			wantAlert: false,
		},
		{
			name: "non-driver event ignored",
			event: &ShieldEvent{
				TenantID:   1,
				AssetID:    "host2",
				Category:   CategoryTelemetryGap,
				DriverHash: "abc123def456",
				Timestamp:  time.Now(),
			},
			wantAlert: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			alerts := d.RecordEvent(tt.event)
			if tt.wantAlert && len(alerts) == 0 {
				t.Error("RecordEvent() returned no alerts, want alert")
			}
			if !tt.wantAlert && len(alerts) > 0 {
				t.Errorf("RecordEvent() returned %d alerts, want none", len(alerts))
			}
			if tt.wantAlert && len(alerts) > 0 && alerts[0].ThreatType != tt.wantType {
				t.Errorf("alert type = %q, want %q", alerts[0].ThreatType, tt.wantType)
			}
		})
	}
}

func TestDetectEDRProcessKill(t *testing.T) {
	d := NewDetector()

	evt := &ShieldEvent{
		TenantID:    1,
		AssetID:     "host1",
		Hostname:    "WORKSTATION-01",
		Category:    CategoryProcessTampering,
		ProcessName: "MsMpEng.exe",
		Provider:    "defender",
		Metadata:    map[string]string{"action": "killed"},
		Timestamp:   time.Now(),
	}

	alerts := d.RecordEvent(evt)
	if len(alerts) == 0 {
		t.Fatal("RecordEvent() returned no alerts for edr process kill")
	}
	if alerts[0].ThreatType != ThreatEDRProcessKill {
		t.Errorf("alert type = %q, want %q", alerts[0].ThreatType, ThreatEDRProcessKill)
	}
	if alerts[0].RiskScore != 90 {
		t.Errorf("risk score = %v, want 90", alerts[0].RiskScore)
	}
}

func TestDetectEDRSilencing(t *testing.T) {
	d := NewDetector()

	evt := &ShieldEvent{
		TenantID: 1,
		AssetID:  "host1",
		Hostname: "WS-01",
		Category: CategoryAgentHealth,
		Provider: "crowdstrike",
		Metadata: map[string]string{
			"status":          "inactive",
			"previous_status": "active",
			"host_reachable":  "true",
		},
		Timestamp: time.Now(),
	}

	alerts := d.RecordEvent(evt)
	if len(alerts) == 0 {
		t.Fatal("RecordEvent() returned no alerts for edr silencing")
	}
	if alerts[0].ThreatType != ThreatEDRSilencing {
		t.Errorf("alert type = %q, want %q", alerts[0].ThreatType, ThreatEDRSilencing)
	}
}

func TestDetectTelemetryGap(t *testing.T) {
	d := NewDetector()

	// Build up a baseline first.
	for i := 0; i < 10; i++ {
		d.RecordEvent(&ShieldEvent{
			TenantID:  1,
			AssetID:   "host1",
			Hostname:  "WS-01",
			Category:  CategoryAgentHealth,
			EventRate: 100.0,
			Timestamp: time.Now(),
		})
	}

	// Now send a telemetry gap event.
	alerts := d.RecordEvent(&ShieldEvent{
		TenantID:  1,
		AssetID:   "host1",
		Hostname:  "WS-01",
		Category:  CategoryTelemetryGap,
		EventRate: 5.0,
		Timestamp: time.Now(),
	})

	if len(alerts) == 0 {
		t.Fatal("RecordEvent() returned no alerts for telemetry gap")
	}
	if alerts[0].ThreatType != ThreatTelemetryGap {
		t.Errorf("alert type = %q, want %q", alerts[0].ThreatType, ThreatTelemetryGap)
	}
}

func TestDetectCallbackTampering(t *testing.T) {
	d := NewDetector()

	alerts := d.RecordEvent(&ShieldEvent{
		TenantID:  1,
		AssetID:   "host1",
		Hostname:  "SRV-01",
		Category:  CategoryCallbackIntegrity,
		Provider:  "defender",
		Metadata:  map[string]string{"action": "removed"},
		Timestamp: time.Now(),
	})

	if len(alerts) == 0 {
		t.Fatal("RecordEvent() returned no alerts for callback tampering")
	}
	if alerts[0].ThreatType != ThreatCallbackTampering {
		t.Errorf("alert type = %q, want %q", alerts[0].ThreatType, ThreatCallbackTampering)
	}
	if alerts[0].RiskScore != 95 {
		t.Errorf("risk score = %v, want 95", alerts[0].RiskScore)
	}
}

func TestDetectWFPFilterTampering(t *testing.T) {
	d := NewDetector()

	alerts := d.RecordEvent(&ShieldEvent{
		TenantID: 1,
		AssetID:  "host1",
		Hostname: "WS-01",
		Category: CategoryNetworkFilter,
		Metadata: map[string]string{
			"filter_action":  "block",
			"target_process": "CrowdStrike.exe",
		},
		Timestamp: time.Now(),
	})

	if len(alerts) == 0 {
		t.Fatal("RecordEvent() returned no alerts for wfp filter tampering")
	}
	if alerts[0].ThreatType != ThreatWFPFilterTampering {
		t.Errorf("alert type = %q, want %q", alerts[0].ThreatType, ThreatWFPFilterTampering)
	}
}

func TestDetectETWTampering(t *testing.T) {
	d := NewDetector()

	alerts := d.RecordEvent(&ShieldEvent{
		TenantID:  1,
		AssetID:   "host1",
		Hostname:  "WS-01",
		Category:  CategoryCallbackIntegrity,
		Metadata:  map[string]string{"etw_action": "disabled"},
		Timestamp: time.Now(),
	})

	if len(alerts) == 0 {
		t.Fatal("RecordEvent() returned no alerts for etw tampering")
	}
	if alerts[0].ThreatType != ThreatETWTampering {
		t.Errorf("alert type = %q, want %q", alerts[0].ThreatType, ThreatETWTampering)
	}
}

func TestDetectFleetEDROutage(t *testing.T) {
	d := NewDetector()

	// Add 10 agents, make 2 go offline
	for i := 0; i < 10; i++ {
		key := assetKey(1, fmt.Sprintf("host%d", i))
		d.fleet.UpdateAgent(key, true)
	}
	// Take 2 offline (20% > 10% threshold)
	d.fleet.UpdateAgent(assetKey(1, "host0"), false)
	d.fleet.UpdateAgent(assetKey(1, "host1"), false)

	alerts := d.RecordEvent(&ShieldEvent{
		TenantID:  1,
		AssetID:   "host0",
		Hostname:  "WS-00",
		Category:  CategoryAgentHealth,
		Metadata:  map[string]string{"status": "inactive"},
		Timestamp: time.Now(),
	})

	found := false
	for _, a := range alerts {
		if a.ThreatType == ThreatFleetEDROutage {
			found = true
			if a.RiskScore != 95 {
				t.Errorf("risk score = %v, want 95", a.RiskScore)
			}
		}
	}
	if !found {
		t.Error("RecordEvent() did not detect fleet edr outage")
	}
}

func TestDetectAgentDowngrade(t *testing.T) {
	d := NewDetector()

	// Establish baseline with version 7.0.0
	d.RecordEvent(&ShieldEvent{
		TenantID:  1,
		AssetID:   "host1",
		Hostname:  "WS-01",
		Category:  CategoryAgentHealth,
		Metadata:  map[string]string{"agent_version": "7.0.0", "status": "active"},
		Timestamp: time.Now(),
	})

	// Now report a downgraded version
	alerts := d.RecordEvent(&ShieldEvent{
		TenantID:  1,
		AssetID:   "host1",
		Hostname:  "WS-01",
		Category:  CategoryAgentHealth,
		Metadata:  map[string]string{"agent_version": "6.5.0", "status": "active"},
		Timestamp: time.Now(),
	})

	found := false
	for _, a := range alerts {
		if a.ThreatType == ThreatAgentDowngrade {
			found = true
			if a.RiskScore != 75 {
				t.Errorf("risk score = %v, want 75", a.RiskScore)
			}
		}
	}
	if !found {
		t.Error("RecordEvent() did not detect agent downgrade")
	}
}

func TestDetectMiniFilterDetach(t *testing.T) {
	d := NewDetector()

	alerts := d.RecordEvent(&ShieldEvent{
		TenantID: 1,
		AssetID:  "host1",
		Hostname: "SRV-01",
		Category: CategoryCallbackIntegrity,
		Metadata: map[string]string{
			"minifilter_action": "detached",
			"altitude":          "328010",
		},
		Timestamp: time.Now(),
	})

	if len(alerts) == 0 {
		t.Fatal("RecordEvent() returned no alerts for minifilter detach")
	}
	if alerts[0].ThreatType != ThreatMiniFilterDetach {
		t.Errorf("alert type = %q, want %q", alerts[0].ThreatType, ThreatMiniFilterDetach)
	}
}

func TestDetectDriverExploitChain(t *testing.T) {
	d := NewDetector()
	d.LoadLOLDrivers([]LOLDriver{
		{SHA256: "deadbeef1234", FileName: "DBUtil_2_3.sys", Category: "vulnerable"},
	})

	now := time.Now()

	// Step 1: Load vulnerable driver
	d.RecordEvent(&ShieldEvent{
		TenantID:   1,
		AssetID:    "host1",
		Hostname:   "WS-01",
		Category:   CategoryDriverLoad,
		DriverHash: "deadbeef1234",
		Timestamp:  now,
	})

	// Step 2: Kill EDR within 60s
	alerts := d.RecordEvent(&ShieldEvent{
		TenantID:    1,
		AssetID:     "host1",
		Hostname:    "WS-01",
		Category:    CategoryProcessTampering,
		ProcessName: "SentinelAgent.exe",
		Metadata:    map[string]string{"action": "killed"},
		Timestamp:   now.Add(30 * time.Second),
	})

	found := false
	for _, a := range alerts {
		if a.ThreatType == ThreatDriverExploitChain {
			found = true
			if a.RiskScore != 100 {
				t.Errorf("risk score = %v, want 100", a.RiskScore)
			}
		}
	}
	if !found {
		t.Error("RecordEvent() did not detect driver exploit chain")
	}
}

func TestMultiTenantIsolation(t *testing.T) {
	d := NewDetector()
	d.LoadLOLDrivers([]LOLDriver{
		{SHA256: "vuln_driver_hash", FileName: "evil.sys", Category: "vulnerable"},
	})

	// Tenant 1 loads a vulnerable driver
	alerts1 := d.RecordEvent(&ShieldEvent{
		TenantID:   1,
		AssetID:    "host1",
		Hostname:   "T1-WS-01",
		Category:   CategoryDriverLoad,
		DriverHash: "vuln_driver_hash",
		Timestamp:  time.Now(),
	})

	// Tenant 2 loads a normal driver
	alerts2 := d.RecordEvent(&ShieldEvent{
		TenantID:   2,
		AssetID:    "host1",
		Hostname:   "T2-WS-01",
		Category:   CategoryDriverLoad,
		DriverHash: "safe_hash",
		Timestamp:  time.Now(),
	})

	if len(alerts1) == 0 {
		t.Error("tenant 1 should have triggered an alert")
	}
	if len(alerts2) > 0 {
		t.Error("tenant 2 should not have triggered an alert")
	}

	// Risk assessment should be tenant-isolated
	risk1 := d.AssessRisk(1, "host1")
	risk2 := d.AssessRisk(2, "host1")

	if risk1 <= 0 {
		t.Errorf("tenant 1 risk = %v, want > 0", risk1)
	}
	if risk2 != 0 {
		t.Errorf("tenant 2 risk = %v, want 0", risk2)
	}
}

func TestAssessRiskCappedAt100(t *testing.T) {
	d := NewDetector()
	d.LoadLOLDrivers([]LOLDriver{
		{SHA256: "hash1", FileName: "d1.sys", Category: "vulnerable"},
		{SHA256: "hash2", FileName: "d2.sys", Category: "vulnerable"},
	})

	// Trigger multiple high-score alerts
	d.RecordEvent(&ShieldEvent{
		TenantID: 1, AssetID: "host1", Hostname: "WS",
		Category: CategoryDriverLoad, DriverHash: "hash1",
		Timestamp: time.Now(),
	})
	d.RecordEvent(&ShieldEvent{
		TenantID: 1, AssetID: "host1", Hostname: "WS",
		Category: CategoryDriverLoad, DriverHash: "hash2",
		Timestamp: time.Now(),
	})

	risk := d.AssessRisk(1, "host1")
	if risk != 100 {
		t.Errorf("AssessRisk() = %v, want 100 (capped)", risk)
	}
}

func TestParseLOLDrivers(t *testing.T) {
	data := []byte(`[
		{
			"Id": "test1",
			"Author": "loldrivers",
			"Category": "Vulnerable",
			"Commands": {"Description": "test driver", "Command": "sc create"},
			"KnownVulnerableSamples": [
				{"SHA256": "ABCDEF123456", "MD5": "md5hash", "Filename": "RTCore64.sys"},
				{"SHA256": "", "MD5": "", "Filename": "empty.sys"}
			]
		}
	]`)

	drivers, err := ParseLOLDrivers(data)
	if err != nil {
		t.Fatalf("ParseLOLDrivers() error = %v", err)
	}

	if len(drivers) != 1 {
		t.Fatalf("ParseLOLDrivers() returned %d drivers, want 1 (empty SHA256 should be skipped)", len(drivers))
	}

	if drivers[0].SHA256 != "abcdef123456" {
		t.Errorf("SHA256 = %q, want %q (should be lowercased)", drivers[0].SHA256, "abcdef123456")
	}
	if drivers[0].FileName != "RTCore64.sys" {
		t.Errorf("FileName = %q, want %q", drivers[0].FileName, "RTCore64.sys")
	}
}

func TestBaselineDeviation(t *testing.T) {
	tests := []struct {
		name     string
		baseline float64
		current  float64
		want     float64
	}{
		{"equal rates", 100, 100, 0},
		{"zero current", 100, 0, 100},
		{"half rate", 100, 50, 50},
		{"zero baseline", 0, 50, 0},
		{"above baseline", 100, 200, 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := BaselineDeviation(tt.baseline, tt.current)
			if got != tt.want {
				t.Errorf("BaselineDeviation(%v, %v) = %v, want %v", tt.baseline, tt.current, got, tt.want)
			}
		})
	}
}

func TestFleetStatus(t *testing.T) {
	f := NewFleetStatus()

	f.UpdateAgent("1:host1", true)
	f.UpdateAgent("1:host2", true)
	f.UpdateAgent("1:host3", false)

	if f.TotalAgents() != 3 {
		t.Errorf("TotalAgents() = %d, want 3", f.TotalAgents())
	}

	pct := f.OfflinePercent(5 * time.Minute)
	// 1 out of 3 offline = 33.3%
	if pct < 30 || pct > 35 {
		t.Errorf("OfflinePercent() = %.1f, want ~33.3", pct)
	}

	hosts := f.RecentOfflineHosts(5 * time.Minute)
	if len(hosts) != 1 {
		t.Errorf("RecentOfflineHosts() = %d hosts, want 1", len(hosts))
	}
}

func TestCanaryManager(t *testing.T) {
	cm := NewCanaryManager()

	cm.Inject(1, "host1", "canary-001", 50*time.Millisecond)

	if cm.PendingCount() != 1 {
		t.Errorf("PendingCount() = %d, want 1", cm.PendingCount())
	}

	// Confirm it
	if !cm.Confirm("canary-001") {
		t.Error("Confirm() returned false, want true")
	}

	// Non-existent canary
	if cm.Confirm("nonexistent") {
		t.Error("Confirm() returned true for nonexistent canary")
	}

	// Test expiry
	cm.Inject(1, "host2", "canary-002", 1*time.Millisecond)
	time.Sleep(5 * time.Millisecond)

	expired := cm.CheckExpired()
	if len(expired) != 1 {
		t.Errorf("CheckExpired() returned %d, want 1", len(expired))
	}
}

func TestUpdateBaseline(t *testing.T) {
	bl := &AgentBaseline{}

	// First update sets initial value
	UpdateBaseline(bl, 100.0)
	if bl.AvgEventRate != 100.0 {
		t.Errorf("first update: AvgEventRate = %v, want 100.0", bl.AvgEventRate)
	}

	// Subsequent updates use EMA
	UpdateBaseline(bl, 200.0)
	if bl.AvgEventRate <= 100.0 || bl.AvgEventRate >= 200.0 {
		t.Errorf("ema update: AvgEventRate = %v, want between 100 and 200", bl.AvgEventRate)
	}
}
