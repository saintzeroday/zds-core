package cirp

import "testing"

func TestValidPlanStatus(t *testing.T) {
	tests := []struct {
		input string
		want  bool
	}{
		{"draft", true},
		{"active", true},
		{"archived", true},
		{"deleted", false},
		{"", false},
	}
	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			if got := ValidPlanStatus(tt.input); got != tt.want {
				t.Errorf("ValidPlanStatus(%q) = %v, want %v", tt.input, got, tt.want)
			}
		})
	}
}

func TestValidContactRole(t *testing.T) {
	tests := []struct {
		input string
		want  bool
	}{
		{RoleIncidentCommander, true},
		{RoleLeadAnalyst, true},
		{RoleLegal, true},
		{RoleHR, true},
		{RoleExecutive, true},
		{RoleVendor, true},
		{RoleLawEnforcement, true},
		{"ceo", false},
		{"", false},
	}
	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			if got := ValidContactRole(tt.input); got != tt.want {
				t.Errorf("ValidContactRole(%q) = %v, want %v", tt.input, got, tt.want)
			}
		})
	}
}
