package shadowai

import (
	"regexp"
	"testing"

	"github.com/saintzeroday/zds-core/agent"
	"github.com/saintzeroday/zds-core/model"
)

func TestDefaultCatalog(t *testing.T) {
	catalog := DefaultCatalog()
	if len(catalog) < 30 {
		t.Errorf("DefaultCatalog() returned %d entries, want at least 30", len(catalog))
	}

	for i, entry := range catalog {
		if entry.Name == "" {
			t.Errorf("catalog[%d].Name is empty", i)
		}
		if entry.Category == "" {
			t.Errorf("catalog[%d] (%s) Category is empty", i, entry.Name)
		}
		// Verify all regex patterns compile
		for _, p := range entry.SoftwarePatterns {
			if _, err := regexp.Compile(p); err != nil {
				t.Errorf("catalog[%d] (%s) invalid regex %q: %v", i, entry.Name, p, err)
			}
		}
	}
}

func TestMatchSoftware(t *testing.T) {
	d := NewDetector()

	tests := []struct {
		name     string
		software []model.Software
		wantTool string
		wantN    int
	}{
		{
			name: "match ollama",
			software: []model.Software{
				{TenantID: 1, Name: "Ollama 0.3.12", Version: "0.3.12"},
			},
			wantTool: "Ollama",
			wantN:    1,
		},
		{
			name: "match github copilot",
			software: []model.Software{
				{TenantID: 1, Name: "GitHub.Copilot.Extension", Version: "1.2.3"},
			},
			wantTool: "GitHub Copilot",
			wantN:    1,
		},
		{
			name: "no match",
			software: []model.Software{
				{TenantID: 1, Name: "Google Chrome", Version: "122.0"},
			},
			wantN: 0,
		},
		{
			name: "match grammarly",
			software: []model.Software{
				{TenantID: 1, Name: "Grammarly for Windows", Version: "1.0"},
			},
			wantTool: "Grammarly",
			wantN:    1,
		},
		{
			name:     "empty input",
			software: nil,
			wantN:    0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := d.MatchSoftware(tt.software, 1, "ws01", "10.0.0.5")
			if len(got) != tt.wantN {
				t.Errorf("MatchSoftware() returned %d discoveries, want %d", len(got), tt.wantN)
				return
			}
			if tt.wantN > 0 && got[0].ToolName != tt.wantTool {
				t.Errorf("MatchSoftware() tool = %q, want %q", got[0].ToolName, tt.wantTool)
			}
		})
	}
}

func TestMatchProcesses(t *testing.T) {
	d := NewDetector()

	tests := []struct {
		name     string
		ports    []agent.OpenPort
		wantTool string
		wantN    int
	}{
		{
			name: "match ollama process",
			ports: []agent.OpenPort{
				{Port: 11434, Protocol: "tcp", Process: "ollama"},
			},
			wantTool: "Ollama",
			wantN:    1,
		},
		{
			name: "no process name",
			ports: []agent.OpenPort{
				{Port: 80, Protocol: "tcp"},
			},
			wantN: 0,
		},
		{
			name: "unknown process",
			ports: []agent.OpenPort{
				{Port: 8080, Protocol: "tcp", Process: "nginx"},
			},
			wantN: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := d.MatchProcesses(tt.ports, 1, "ws01", "10.0.0.5")
			if len(got) != tt.wantN {
				t.Errorf("MatchProcesses() returned %d discoveries, want %d", len(got), tt.wantN)
				return
			}
			if tt.wantN > 0 && got[0].ToolName != tt.wantTool {
				t.Errorf("MatchProcesses() tool = %q, want %q", got[0].ToolName, tt.wantTool)
			}
		})
	}
}

func TestMatchPorts(t *testing.T) {
	d := NewDetector()

	tests := []struct {
		name     string
		ports    []agent.OpenPort
		wantTool string
		wantN    int
	}{
		{
			name: "match ollama port",
			ports: []agent.OpenPort{
				{Port: 11434, Protocol: "tcp"},
			},
			wantTool: "Ollama",
			wantN:    1,
		},
		{
			name: "match lm studio port",
			ports: []agent.OpenPort{
				{Port: 1234, Protocol: "tcp"},
			},
			wantTool: "LM Studio",
			wantN:    1,
		},
		{
			name: "match comfyui port",
			ports: []agent.OpenPort{
				{Port: 8188, Protocol: "tcp"},
			},
			wantTool: "ComfyUI",
			wantN:    1,
		},
		{
			name: "no match common port",
			ports: []agent.OpenPort{
				{Port: 443, Protocol: "tcp"},
			},
			wantN: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := d.MatchPorts(tt.ports, 1, "ws01", "10.0.0.5")
			if len(got) != tt.wantN {
				t.Errorf("MatchPorts() returned %d discoveries, want %d", len(got), tt.wantN)
				return
			}
			if tt.wantN > 0 && got[0].ToolName != tt.wantTool {
				t.Errorf("MatchPorts() tool = %q, want %q", got[0].ToolName, tt.wantTool)
			}
		})
	}
}

func TestMatchServices(t *testing.T) {
	d := NewDetector()

	tests := []struct {
		name     string
		services []agent.ServiceInfo
		wantN    int
	}{
		{
			name: "match ollama service",
			services: []agent.ServiceInfo{
				{Name: "ollama", DisplayName: "Ollama Service", Status: "running"},
			},
			wantN: 1,
		},
		{
			name: "stopped service not matched",
			services: []agent.ServiceInfo{
				{Name: "ollama", DisplayName: "Ollama Service", Status: "stopped"},
			},
			wantN: 0,
		},
		{
			name: "unrelated service",
			services: []agent.ServiceInfo{
				{Name: "sshd", DisplayName: "OpenSSH Server", Status: "running"},
			},
			wantN: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := d.MatchServices(tt.services, 1, "ws01", "10.0.0.5")
			if len(got) != tt.wantN {
				t.Errorf("MatchServices() returned %d discoveries, want %d", len(got), tt.wantN)
			}
		})
	}
}

func TestScoreDiscovery(t *testing.T) {
	d := NewDetector()

	tests := []struct {
		name      string
		entry     CatalogEntry
		policy    *Policy
		wantRange [2]int // min, max
	}{
		{
			name: "unauthorized cloud data-capable",
			entry: CatalogEntry{
				DataCapable: true, CloudBased: true, EnterpriseAvail: false,
				Category: CategoryChatAssistant,
			},
			policy:    nil,
			wantRange: [2]int{70, 80},
		},
		{
			name: "approved tool",
			entry: CatalogEntry{
				DataCapable: true, CloudBased: true, EnterpriseAvail: true,
				Category: CategoryCodingAssist,
			},
			policy:    &Policy{Action: "approve"},
			wantRange: [2]int{30, 40},
		},
		{
			name: "blocked but running",
			entry: CatalogEntry{
				DataCapable: true, CloudBased: true, EnterpriseAvail: true,
				Category: CategoryChatAssistant,
			},
			policy:    &Policy{Action: "block"},
			wantRange: [2]int{90, 90},
		},
		{
			name: "local llm reduces score",
			entry: CatalogEntry{
				DataCapable: true, CloudBased: false, EnterpriseAvail: false,
				Category: CategoryLocalLLM,
			},
			policy:    nil,
			wantRange: [2]int{45, 55},
		},
		{
			name: "risk override",
			entry: CatalogEntry{
				DataCapable: true, CloudBased: true,
				Category: CategoryChatAssistant,
			},
			policy:    &Policy{Action: "block", RiskOverride: 99},
			wantRange: [2]int{99, 99},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			disc := &Discovery{Status: StatusPendingReview}
			got := d.ScoreDiscovery(disc, &tt.entry, tt.policy)
			if got < tt.wantRange[0] || got > tt.wantRange[1] {
				t.Errorf("ScoreDiscovery() = %d, want %d-%d", got, tt.wantRange[0], tt.wantRange[1])
			}
		})
	}
}

func TestApplyPolicies(t *testing.T) {
	d := NewDetector()

	discoveries := []*Discovery{
		{CatalogID: 1, Category: CategoryChatAssistant, Status: StatusPendingReview},
		{CatalogID: 2, Category: CategoryChatAssistant, Status: StatusPendingReview},
		{CatalogID: 16, Category: CategoryLocalLLM, Status: StatusPendingReview},
	}

	policies := []Policy{
		{CatalogID: 1, Action: "approve"},
		{Category: CategoryLocalLLM, Action: "block"},
	}

	result := d.ApplyPolicies(discoveries, policies)

	if result[0].Status != StatusApproved {
		t.Errorf("discovery[0] status = %q, want %q", result[0].Status, StatusApproved)
	}
	if result[1].Status != StatusPendingReview {
		t.Errorf("discovery[1] status = %q, want %q", result[1].Status, StatusPendingReview)
	}
	if result[2].Status != StatusUnauthorized {
		t.Errorf("discovery[2] status = %q, want %q", result[2].Status, StatusUnauthorized)
	}
}

func TestScoreDiscoveryCap(t *testing.T) {
	d := NewDetector()

	// Max possible score without override should cap at 100
	entry := &CatalogEntry{
		DataCapable: true, CloudBased: true, EnterpriseAvail: false,
		Category: CategoryChatAssistant,
	}
	policy := &Policy{Action: "block"}
	disc := &Discovery{}
	score := d.ScoreDiscovery(disc, entry, policy)
	if score > 100 {
		t.Errorf("ScoreDiscovery() = %d, should not exceed 100", score)
	}
}
