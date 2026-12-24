package integration

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestValidateSlackConfig(t *testing.T) {
	tests := []struct {
		name    string
		config  map[string]string
		wantErr bool
	}{
		{
			name:    "valid config",
			config:  map[string]string{"webhook_url": "https://hooks.slack.com/services/T00/B00/xxx"},
			wantErr: false,
		},
		{
			name:    "missing webhook_url",
			config:  map[string]string{},
			wantErr: true,
		},
		{
			name:    "http not https",
			config:  map[string]string{"webhook_url": "http://hooks.slack.com/services/T00/B00/xxx"},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateSlackConfig(tt.config)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateSlackConfig() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestSlackSeverityToColor(t *testing.T) {
	tests := []struct {
		severity string
		want     string
	}{
		{"critical", "#d10000"},
		{"high", "#ff8800"},
		{"medium", "#ffcc00"},
		{"low", "#36a64f"},
		{"info", "#808080"},
		{"CRITICAL", "#d10000"},
		{"", "#808080"},
	}

	for _, tt := range tests {
		t.Run(tt.severity, func(t *testing.T) {
			got := SlackSeverityToColor(tt.severity)
			if got != tt.want {
				t.Errorf("SlackSeverityToColor(%q) = %q, want %q", tt.severity, got, tt.want)
			}
		})
	}
}

func TestSlackSendAlertWithServer(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		if r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("content-type = %s, want application/json", r.Header.Get("Content-Type"))
		}

		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decoding payload: %v", err)
		}

		attachments, ok := payload["attachments"].([]interface{})
		if !ok || len(attachments) == 0 {
			t.Error("missing attachments in payload")
		}

		w.WriteHeader(http.StatusOK)
		w.Write([]byte("ok"))
	}))
	defer srv.Close()

	// Use the test server's client to handle TLS.
	client := &slackWebhookClient{client: srv.Client()}

	intg := &Integration{
		ID:       1,
		Provider: ProviderSlack,
		Config:   map[string]string{"webhook_url": srv.URL},
	}

	msg := AlertMessage{
		Title:    "Critical Vuln Detected",
		Severity: "critical",
		Details:  "CVE-2021-44228 found on 10.0.0.5",
		URL:      "https://zds.local/findings/123",
	}

	result, err := client.SendAlert(intg, msg)
	if err != nil {
		t.Fatalf("SendAlert() error = %v", err)
	}
	if !result.Success {
		t.Errorf("result.Success = false, want true (error: %s)", result.Error)
	}
}

func TestSlackSendAlertValidationFailure(t *testing.T) {
	client := NewSlackClient()
	intg := &Integration{
		ID:       1,
		Provider: ProviderSlack,
		Config:   map[string]string{}, // missing webhook_url
	}

	msg := AlertMessage{Title: "test", Severity: "low"}
	result, err := client.SendAlert(intg, msg)
	if err == nil {
		t.Error("SendAlert() error = nil, want validation error")
	}
	if result == nil {
		t.Fatal("SendAlert() result = nil, want non-nil")
	}
	if result.Success {
		t.Error("result.Success = true, want false")
	}
}
