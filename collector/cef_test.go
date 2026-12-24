package collector

import (
	"testing"
)

func TestParseCEF(t *testing.T) {
	line := "CEF:0|Vendor|Product|1.0|100|Login Failed|7|"
	got, err := ParseCEF(line)
	if err != nil {
		t.Fatalf("ParseCEF(%q) error: %v", line, err)
	}
	if got.Version != 0 {
		t.Errorf("Version = %d, want 0", got.Version)
	}
	if got.DeviceVendor != "Vendor" {
		t.Errorf("DeviceVendor = %q, want %q", got.DeviceVendor, "Vendor")
	}
	if got.DeviceProduct != "Product" {
		t.Errorf("DeviceProduct = %q, want %q", got.DeviceProduct, "Product")
	}
	if got.DeviceVersion != "1.0" {
		t.Errorf("DeviceVersion = %q, want %q", got.DeviceVersion, "1.0")
	}
	if got.SignatureID != "100" {
		t.Errorf("SignatureID = %q, want %q", got.SignatureID, "100")
	}
	if got.Name != "Login Failed" {
		t.Errorf("Name = %q, want %q", got.Name, "Login Failed")
	}
	if got.Severity != 7 {
		t.Errorf("Severity = %d, want 7", got.Severity)
	}
}

func TestParseCEFWithExtensions(t *testing.T) {
	line := "CEF:0|Security|IDS|4.0|200|SQL Injection|9|src=192.168.1.1 dst=10.0.0.1 dpt=443 msg=SQL injection attempt"
	got, err := ParseCEF(line)
	if err != nil {
		t.Fatalf("ParseCEF(%q) error: %v", line, err)
	}
	if got.Severity != 9 {
		t.Errorf("Severity = %d, want 9", got.Severity)
	}

	tests := []struct {
		key  string
		want string
	}{
		{"src", "192.168.1.1"},
		{"dst", "10.0.0.1"},
		{"dpt", "443"},
		{"msg", "SQL injection attempt"},
	}
	for _, tt := range tests {
		t.Run(tt.key, func(t *testing.T) {
			if v, ok := got.Extensions[tt.key]; !ok {
				t.Errorf("Extensions[%q] missing", tt.key)
			} else if v != tt.want {
				t.Errorf("Extensions[%q] = %q, want %q", tt.key, v, tt.want)
			}
		})
	}
}

func TestParseCEFEscapedPipe(t *testing.T) {
	line := `CEF:0|Vendor\|Corp|Product|1.0|100|Name|5|`
	got, err := ParseCEF(line)
	if err != nil {
		t.Fatalf("ParseCEF(%q) error: %v", line, err)
	}
	if got.DeviceVendor != "Vendor|Corp" {
		t.Errorf("DeviceVendor = %q, want %q", got.DeviceVendor, "Vendor|Corp")
	}
}

func TestParseCEFEmpty(t *testing.T) {
	_, err := ParseCEF("")
	if err == nil {
		t.Error("ParseCEF(\"\") expected error, got nil")
	}
}

func TestParseCEFInvalid(t *testing.T) {
	tests := []struct {
		name  string
		input string
	}{
		{"no_prefix", "not a cef line"},
		{"too_few_fields", "CEF:0|Vendor|Product"},
		{"bad_version", "CEF:abc|V|P|1|1|N|5|"},
		{"bad_severity", "CEF:0|V|P|1|1|N|abc|"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseCEF(tt.input)
			if err == nil {
				t.Errorf("ParseCEF(%q) expected error, got nil", tt.input)
			}
		})
	}
}
