package edr

import "testing"

func TestNormalizeSeverity(t *testing.T) {
	t.Helper()
	tests := []struct {
		name     string
		vendor   string
		input    string
		want     string
	}{
		// CrowdStrike mappings
		{name: "cs critical", vendor: "crowdstrike", input: "Critical", want: "critical"},
		{name: "cs high", vendor: "crowdstrike", input: "High", want: "high"},
		{name: "cs medium", vendor: "crowdstrike", input: "Medium", want: "medium"},
		{name: "cs low", vendor: "crowdstrike", input: "Low", want: "low"},
		{name: "cs informational", vendor: "crowdstrike", input: "Informational", want: "info"},

		// SentinelOne mappings
		{name: "s1 critical", vendor: "sentinelone", input: "Critical", want: "critical"},
		{name: "s1 high", vendor: "sentinelone", input: "High", want: "high"},
		{name: "s1 medium", vendor: "sentinelone", input: "Medium", want: "medium"},
		{name: "s1 low", vendor: "sentinelone", input: "Low", want: "low"},
		{name: "s1 info", vendor: "sentinelone", input: "Info", want: "info"},

		// Defender mappings (no native critical)
		{name: "def high", vendor: "defender", input: "High", want: "high"},
		{name: "def medium", vendor: "defender", input: "Medium", want: "medium"},
		{name: "def low", vendor: "defender", input: "Low", want: "low"},
		{name: "def informational", vendor: "defender", input: "Informational", want: "info"},

		// Edge cases
		{name: "empty", vendor: "any", input: "", want: "info"},
		{name: "unknown", vendor: "any", input: "UNKNOWN", want: "info"},
		{name: "whitespace", vendor: "any", input: "  High  ", want: "high"},
		{name: "lowercase", vendor: "any", input: "critical", want: "critical"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := NormalizeSeverity(tt.vendor, tt.input)
			if got != tt.want {
				t.Errorf("NormalizeSeverity(%q, %q) = %q, want %q", tt.vendor, tt.input, got, tt.want)
			}
		})
	}
}

func TestWazuhLevelToSeverity(t *testing.T) {
	tests := []struct {
		name  string
		level int
		want  string
	}{
		{name: "level 0", level: 0, want: "info"},
		{name: "level 2", level: 2, want: "info"},
		{name: "level 3", level: 3, want: "low"},
		{name: "level 4", level: 4, want: "low"},
		{name: "level 5", level: 5, want: "medium"},
		{name: "level 7", level: 7, want: "medium"},
		{name: "level 8", level: 8, want: "high"},
		{name: "level 11", level: 11, want: "high"},
		{name: "level 12", level: 12, want: "critical"},
		{name: "level 15", level: 15, want: "critical"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := WazuhLevelToSeverity(tt.level)
			if got != tt.want {
				t.Errorf("WazuhLevelToSeverity(%d) = %q, want %q", tt.level, got, tt.want)
			}
		})
	}
}

func TestNormalizeStatus(t *testing.T) {
	tests := []struct {
		name   string
		vendor string
		input  string
		want   string
	}{
		// Wazuh
		{name: "wazuh active", vendor: "wazuh", input: "active", want: "active"},
		{name: "wazuh disconnected", vendor: "wazuh", input: "disconnected", want: "inactive"},
		{name: "wazuh never_connected", vendor: "wazuh", input: "never_connected", want: "inactive"},

		// CrowdStrike
		{name: "cs normal", vendor: "crowdstrike", input: "normal", want: "active"},
		{name: "cs contained", vendor: "crowdstrike", input: "contained", want: "isolated"},
		{name: "cs offline", vendor: "crowdstrike", input: "offline", want: "inactive"},

		// SentinelOne
		{name: "s1 online", vendor: "sentinelone", input: "online", want: "active"},
		{name: "s1 offline", vendor: "sentinelone", input: "offline", want: "inactive"},
		{name: "s1 isolated", vendor: "sentinelone", input: "isolated", want: "isolated"},

		// Defender
		{name: "def active", vendor: "defender", input: "active", want: "active"},
		{name: "def inactive", vendor: "defender", input: "inactive", want: "inactive"},
		{name: "def isolated", vendor: "defender", input: "isolated", want: "isolated"},

		// Unknown vendor
		{name: "unknown active", vendor: "unknown", input: "active", want: "active"},
		{name: "unknown online", vendor: "unknown", input: "online", want: "active"},
		{name: "unknown other", vendor: "unknown", input: "something", want: "inactive"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := NormalizeStatus(tt.vendor, tt.input)
			if got != tt.want {
				t.Errorf("NormalizeStatus(%q, %q) = %q, want %q", tt.vendor, tt.input, got, tt.want)
			}
		})
	}
}

func TestNormalizeCategory(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{name: "malware", input: "Malware Detection", want: "malware"},
		{name: "virus", input: "Virus found", want: "malware"},
		{name: "exploit", input: "Exploit attempt", want: "exploit"},
		{name: "policy", input: "Policy violation", want: "policy"},
		{name: "network", input: "Network anomaly", want: "network"},
		{name: "behavior", input: "Suspicious behavior", want: "behavior"},
		{name: "unknown", input: "Something else", want: "behavior"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := NormalizeCategory("any", tt.input)
			if got != tt.want {
				t.Errorf("NormalizeCategory(%q, %q) = %q, want %q", "any", tt.input, got, tt.want)
			}
		})
	}
}
