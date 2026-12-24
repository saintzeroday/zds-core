package store

import (
	"testing"

	"github.com/saintzeroday/zds-core/model"
)

func TestApplySeverityRules(t *testing.T) {
	rules := DefaultSeverityRules()

	tests := []struct {
		name         string
		finding      model.Finding
		wantSeverity string
		wantUpgraded bool
	}{
		{
			name:         "no match keeps original severity",
			finding:      model.Finding{Title: "Google Chrome 122.0", Category: "software", Severity: "info"},
			wantSeverity: "info",
			wantUpgraded: false,
		},
		{
			name:         "teamviewer upgrades to medium",
			finding:      model.Finding{Title: "TeamViewer 15.0", Category: "software", Severity: "info"},
			wantSeverity: "medium",
			wantUpgraded: true,
		},
		{
			name:         "anydesk upgrades to medium",
			finding:      model.Finding{Title: "AnyDesk 7.1.13", Category: "software", Severity: "info"},
			wantSeverity: "medium",
			wantUpgraded: true,
		},
		{
			name:         "utorrent upgrades to high",
			finding:      model.Finding{Title: "uTorrent 3.6.0", Category: "software", Severity: "info"},
			wantSeverity: "high",
			wantUpgraded: true,
		},
		{
			name:         "flash player upgrades to critical",
			finding:      model.Finding{Title: "Adobe Flash Player 32.0", Category: "software", Severity: "info"},
			wantSeverity: "critical",
			wantUpgraded: true,
		},
		{
			name:         "already higher than rule keeps original",
			finding:      model.Finding{Title: "TeamViewer 15.0", Category: "software", Severity: "critical"},
			wantSeverity: "critical",
			wantUpgraded: false,
		},
		{
			name:         "telnet port finding upgrades to high",
			finding:      model.Finding{Title: "23/tcp telnet", Category: "port", Severity: "info"},
			wantSeverity: "high",
			wantUpgraded: true,
		},
		{
			name:         "ftp port finding upgrades to medium",
			finding:      model.Finding{Title: "21/tcp ftp vsftpd 3.0", Category: "port", Severity: "info"},
			wantSeverity: "medium",
			wantUpgraded: true,
		},
		{
			name:         "telnet in software category does not match port rule",
			finding:      model.Finding{Title: "PuTTY telnet client", Category: "software", Severity: "info"},
			wantSeverity: "info",
			wantUpgraded: false,
		},
		{
			name:         "internet explorer upgrades to high",
			finding:      model.Finding{Title: "Internet Explorer 11.0", Category: "software", Severity: "info"},
			wantSeverity: "high",
			wantUpgraded: true,
		},
		{
			name:         "java 6 upgrades to critical",
			finding:      model.Finding{Title: "Java 6 Update 45", Category: "software", Severity: "info"},
			wantSeverity: "critical",
			wantUpgraded: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			severity, reason := ApplySeverityRules(&tt.finding, rules)
			if severity != tt.wantSeverity {
				t.Errorf("ApplySeverityRules() severity = %q, want %q", severity, tt.wantSeverity)
			}
			if tt.wantUpgraded && reason == "" {
				t.Error("ApplySeverityRules() reason empty, want non-empty for upgraded finding")
			}
			if !tt.wantUpgraded && reason != "" {
				t.Errorf("ApplySeverityRules() reason = %q, want empty for non-upgraded finding", reason)
			}
		})
	}
}

func TestSeverityRank(t *testing.T) {
	tests := []struct {
		severity string
		want     int
	}{
		{"critical", 4},
		{"high", 3},
		{"medium", 2},
		{"low", 1},
		{"info", 0},
		{"unknown", -1},
	}

	for _, tt := range tests {
		t.Run(tt.severity, func(t *testing.T) {
			got := severityRank(tt.severity)
			if got != tt.want {
				t.Errorf("severityRank(%q) = %d, want %d", tt.severity, got, tt.want)
			}
		})
	}
}
