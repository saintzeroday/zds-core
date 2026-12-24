package datasec

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDefaultRules(t *testing.T) {
	rules := DefaultRules()
	if len(rules) != 10 {
		t.Errorf("DefaultRules() returned %d rules, want 10", len(rules))
	}

	categories := map[string]bool{}
	for _, r := range rules {
		categories[r.Category] = true
	}
	for _, want := range []string{"pii", "pci", "credentials", "phi", "cui"} {
		if !categories[want] {
			t.Errorf("DefaultRules() missing category %q", want)
		}
	}
}

func TestClassifyContentSSN(t *testing.T) {
	content := []byte("Employee SSN: 123-45-6789 on file.")
	results, err := ClassifyContent(content, DefaultRules())
	if err != nil {
		t.Fatalf("ClassifyContent() error: %v", err)
	}
	found := false
	for _, r := range results {
		if r.RuleID == "pii-ssn" {
			found = true
			if r.MatchCount != 1 {
				t.Errorf("SSN match count = %d, want 1", r.MatchCount)
			}
		}
	}
	if !found {
		t.Error("ClassifyContent() did not detect SSN")
	}
}

func TestClassifyContentCreditCard(t *testing.T) {
	content := []byte("Visa: 4111111111111111 MC: 5500000000000004")
	results, err := ClassifyContent(content, DefaultRules())
	if err != nil {
		t.Fatalf("ClassifyContent() error: %v", err)
	}

	foundVisa := false
	foundMC := false
	for _, r := range results {
		if r.RuleID == "pci-visa" {
			foundVisa = true
		}
		if r.RuleID == "pci-mc" {
			foundMC = true
		}
	}
	if !foundVisa {
		t.Error("ClassifyContent() did not detect Visa card")
	}
	if !foundMC {
		t.Error("ClassifyContent() did not detect Mastercard")
	}
}

func TestClassifyContentAWSKey(t *testing.T) {
	content := []byte("aws_access_key_id = AKIAIOSFODNN7EXAMPLE")
	results, err := ClassifyContent(content, DefaultRules())
	if err != nil {
		t.Fatalf("ClassifyContent() error: %v", err)
	}
	found := false
	for _, r := range results {
		if r.RuleID == "cred-aws" {
			found = true
		}
	}
	if !found {
		t.Error("ClassifyContent() did not detect AWS access key")
	}
}

func TestClassifyContentPrivateKey(t *testing.T) {
	content := []byte("-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAK...")
	results, err := ClassifyContent(content, DefaultRules())
	if err != nil {
		t.Fatalf("ClassifyContent() error: %v", err)
	}
	found := false
	for _, r := range results {
		if r.RuleID == "cred-privkey" {
			found = true
		}
	}
	if !found {
		t.Error("ClassifyContent() did not detect private key header")
	}
}

func TestClassifyContentNoMatch(t *testing.T) {
	content := []byte("This is perfectly clean content with no sensitive data.")
	results, err := ClassifyContent(content, DefaultRules())
	if err != nil {
		t.Fatalf("ClassifyContent() error: %v", err)
	}
	if len(results) != 0 {
		t.Errorf("ClassifyContent() returned %d results for clean content, want 0", len(results))
	}
}

func TestClassifyContentMultipleRules(t *testing.T) {
	content := []byte("SSN: 987-65-4321 and card: 4111111111111111")
	results, err := ClassifyContent(content, DefaultRules())
	if err != nil {
		t.Fatalf("ClassifyContent() error: %v", err)
	}

	foundSSN := false
	foundVisa := false
	for _, r := range results {
		if r.RuleID == "pii-ssn" {
			foundSSN = true
		}
		if r.RuleID == "pci-visa" {
			foundVisa = true
		}
	}
	if !foundSSN {
		t.Error("ClassifyContent() did not detect SSN in multi-rule content")
	}
	if !foundVisa {
		t.Error("ClassifyContent() did not detect Visa in multi-rule content")
	}
}

func TestRedactMatch(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{name: "ssn", input: "123-45-6789", want: "12*******89"},
		{name: "short", input: "abcd", want: "abcd"},
		{name: "five chars", input: "abcde", want: "ab*de"},
		{name: "email", input: "user@example.com", want: "us************om"},
		{name: "two chars", input: "ab", want: "ab"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := RedactMatch(tt.input)
			if got != tt.want {
				t.Errorf("RedactMatch(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

func TestLuhnCheck(t *testing.T) {
	tests := []struct {
		name   string
		number string
		want   bool
	}{
		{name: "valid visa", number: "4111111111111111", want: true},
		{name: "valid with dashes", number: "4111-1111-1111-1111", want: true},
		{name: "valid with spaces", number: "4111 1111 1111 1111", want: true},
		{name: "invalid", number: "4111111111111112", want: false},
		{name: "empty", number: "", want: false},
		{name: "valid mc", number: "5500000000000004", want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := LuhnCheck(tt.number)
			if got != tt.want {
				t.Errorf("LuhnCheck(%q) = %v, want %v", tt.number, got, tt.want)
			}
		})
	}
}

func TestHashFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "testfile.txt")
	if err := os.WriteFile(path, []byte("hello world\n"), 0644); err != nil {
		t.Fatalf("failed to write temp file: %v", err)
	}

	hash1, err := HashFile(path)
	if err != nil {
		t.Fatalf("HashFile() error: %v", err)
	}
	if len(hash1) != 64 {
		t.Errorf("HashFile() returned hash of length %d, want 64", len(hash1))
	}

	// Deterministic: same file, same hash.
	hash2, err := HashFile(path)
	if err != nil {
		t.Fatalf("HashFile() second call error: %v", err)
	}
	if hash1 != hash2 {
		t.Errorf("HashFile() not deterministic: %q != %q", hash1, hash2)
	}
}

func TestDefaultFIMPolicy(t *testing.T) {
	policy := DefaultFIMPolicy()
	if len(policy.Paths) == 0 {
		t.Fatal("DefaultFIMPolicy() returned empty paths")
	}

	criticalPaths := map[string]bool{
		"/etc/passwd":          false,
		"/etc/shadow":          false,
		"/etc/sudoers":         false,
		"/etc/ssh/sshd_config": false,
	}
	for _, p := range policy.Paths {
		if _, ok := criticalPaths[p.Path]; ok {
			if p.Criticality != "critical" {
				t.Errorf("path %q criticality = %q, want critical", p.Path, p.Criticality)
			}
			criticalPaths[p.Path] = true
		}
	}
	for path, found := range criticalPaths {
		if !found {
			t.Errorf("DefaultFIMPolicy() missing critical path %q", path)
		}
	}
}

func TestClassifyFIMSeverity(t *testing.T) {
	policy := DefaultFIMPolicy()

	tests := []struct {
		name   string
		path   string
		action string
		want   string
	}{
		{name: "critical path", path: "/etc/passwd", action: "modified", want: "critical"},
		{name: "high path child", path: "/etc/hostname", action: "modified", want: "high"},
		{name: "unknown path", path: "/opt/app/data.txt", action: "modified", want: "medium"},
		{name: "critical shadow", path: "/etc/shadow", action: "deleted", want: "critical"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ClassifyFIMSeverity(tt.path, tt.action, policy)
			if got != tt.want {
				t.Errorf("ClassifyFIMSeverity(%q, %q) = %q, want %q", tt.path, tt.action, got, tt.want)
			}
		})
	}
}
