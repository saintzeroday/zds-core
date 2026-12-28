package integration

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestValidateJiraConfig(t *testing.T) {
	tests := []struct {
		name    string
		config  map[string]string
		wantErr bool
	}{
		{
			name:    "valid config",
			config:  map[string]string{"url": "https://test.atlassian.net", "project": "SEC", "token": "abc123"},
			wantErr: false,
		},
		{
			name:    "missing url",
			config:  map[string]string{"project": "SEC", "token": "abc123"},
			wantErr: true,
		},
		{
			name:    "missing project",
			config:  map[string]string{"url": "https://test.atlassian.net", "token": "abc123"},
			wantErr: true,
		},
		{
			name:    "missing token",
			config:  map[string]string{"url": "https://test.atlassian.net", "project": "SEC"},
			wantErr: true,
		},
		{
			name:    "empty config",
			config:  map[string]string{},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateJiraConfig(tt.config)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateJiraConfig() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestJiraSeverityToPriority(t *testing.T) {
	tests := []struct {
		severity string
		want     string
	}{
		{"critical", "Highest"},
		{"high", "High"},
		{"medium", "Medium"},
		{"low", "Low"},
		{"info", "Medium"},
		{"CRITICAL", "Highest"},
		{"", "Medium"},
	}

	for _, tt := range tests {
		t.Run(tt.severity, func(t *testing.T) {
			got := JiraSeverityToPriority(tt.severity)
			if got != tt.want {
				t.Errorf("JiraSeverityToPriority(%q) = %q, want %q", tt.severity, got, tt.want)
			}
		})
	}
}

func TestJiraCreateTicketWithServer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		if r.URL.Path != "/rest/api/2/issue" {
			t.Errorf("path = %s, want /rest/api/2/issue", r.URL.Path)
		}
		if r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("content-type = %s, want application/json", r.Header.Get("Content-Type"))
		}

		// Check auth header (Bearer for PAT).
		auth := r.Header.Get("Authorization")
		if auth != "Bearer test-token" {
			t.Errorf("Authorization = %q, want %q", auth, "Bearer test-token")
		}

		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(map[string]string{"key": "SEC-123"})
	}))
	defer srv.Close()

	client := NewJiraClientWithHTTP(srv.Client())
	intg := &Integration{
		ID:       1,
		Provider: ProviderJira,
		Config: map[string]string{
			"url":     srv.URL,
			"project": "SEC",
			"token":   "test-token",
		},
	}

	result, err := client.CreateTicket(intg, "Test Vuln", "Description here", "high")
	if err != nil {
		t.Fatalf("CreateTicket() error = %v", err)
	}
	if !result.Success {
		t.Errorf("result.Success = false, want true")
	}
	if result.ExternalID != "SEC-123" {
		t.Errorf("result.ExternalID = %q, want %q", result.ExternalID, "SEC-123")
	}
}

func TestJiraCreateTicketBasicAuth(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok {
			t.Error("expected basic auth")
		}
		if user != "user@test.com" || pass != "api-token" {
			t.Errorf("basic auth = %s:%s, want user@test.com:api-token", user, pass)
		}
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(map[string]string{"key": "SEC-456"})
	}))
	defer srv.Close()

	client := NewJiraClientWithHTTP(srv.Client())
	intg := &Integration{
		ID:       2,
		Provider: ProviderJira,
		Config: map[string]string{
			"url":     srv.URL,
			"project": "SEC",
			"token":   "api-token",
			"email":   "user@test.com",
		},
	}

	result, err := client.CreateTicket(intg, "Test", "Desc", "critical")
	if err != nil {
		t.Fatalf("CreateTicket() error = %v", err)
	}
	if !result.Success {
		t.Error("result.Success = false, want true")
	}
}
