package collector

import (
	"testing"
)

func TestParseJSONLog(t *testing.T) {
	data := []byte(`{"timestamp":"2026-03-20T10:30:00Z","hostname":"web01","message":"connection reset","severity":"error","source":"192.168.1.10"}`)
	got, err := ParseJSONLog(data)
	if err != nil {
		t.Fatalf("ParseJSONLog() error: %v", err)
	}
	if got.Hostname != "web01" {
		t.Errorf("Hostname = %q, want %q", got.Hostname, "web01")
	}
	if got.Message != "connection reset" {
		t.Errorf("Message = %q, want %q", got.Message, "connection reset")
	}
	if got.Severity != 3 {
		t.Errorf("Severity = %d, want 3 (error)", got.Severity)
	}
	if got.Source != "json:192.168.1.10" {
		t.Errorf("Source = %q, want %q", got.Source, "json:192.168.1.10")
	}
	if got.SourceType != "json" {
		t.Errorf("SourceType = %q, want %q", got.SourceType, "json")
	}
	if got.Timestamp.Year() != 2026 {
		t.Errorf("Timestamp.Year() = %d, want 2026", got.Timestamp.Year())
	}
}

func TestParseJSONLogAlternateFields(t *testing.T) {
	data := []byte(`{"time":"2026-03-20T10:30:00Z","host":"db01","msg":"query timeout","level":"warning","app":"postgres"}`)
	got, err := ParseJSONLog(data)
	if err != nil {
		t.Fatalf("ParseJSONLog() error: %v", err)
	}
	if got.Hostname != "db01" {
		t.Errorf("Hostname = %q, want %q", got.Hostname, "db01")
	}
	if got.Message != "query timeout" {
		t.Errorf("Message = %q, want %q", got.Message, "query timeout")
	}
	if got.Severity != 4 {
		t.Errorf("Severity = %d, want 4 (warning)", got.Severity)
	}
	if got.AppName != "postgres" {
		t.Errorf("AppName = %q, want %q", got.AppName, "postgres")
	}
}

func TestParseJSONLogMinimal(t *testing.T) {
	data := []byte(`{"message":"something happened"}`)
	got, err := ParseJSONLog(data)
	if err != nil {
		t.Fatalf("ParseJSONLog() error: %v", err)
	}
	if got.Message != "something happened" {
		t.Errorf("Message = %q, want %q", got.Message, "something happened")
	}
	if got.SourceType != "json" {
		t.Errorf("SourceType = %q, want %q", got.SourceType, "json")
	}
}

func TestParseJSONLogInvalid(t *testing.T) {
	tests := []struct {
		name  string
		input string
	}{
		{"not_json", "this is not json"},
		{"empty_object_raw", ""},
		{"array", `[1,2,3]`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseJSONLog([]byte(tt.input))
			if err == nil {
				t.Errorf("ParseJSONLog(%q) expected error, got nil", tt.input)
			}
		})
	}
}
