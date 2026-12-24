package grc

import (
	"strings"
	"testing"
)

func TestAIControlsCountAndShape(t *testing.T) {
	controls := AIControls()
	if len(controls) < 30 {
		t.Errorf("AIControls() = %d, want >= 30", len(controls))
	}

	seen := map[string]bool{}
	for _, c := range controls {
		if c.ControlID == "" {
			t.Errorf("control with empty ID: %+v", c)
		}
		if seen[c.ControlID] {
			t.Errorf("duplicate control ID %q", c.ControlID)
		}
		seen[c.ControlID] = true
		if c.Title == "" {
			t.Errorf("control %s has empty title", c.ControlID)
		}
		if c.Family != "ai_security" {
			t.Errorf("control %s family = %q, want ai_security", c.ControlID, c.Family)
		}
		if len(c.Frameworks) == 0 {
			t.Errorf("control %s has no framework mappings", c.ControlID)
		}
	}
}

func TestAIControlsCoverAllLayers(t *testing.T) {
	layers := map[string]bool{
		"AISEC-L1-": false,
		"AISEC-L2-": false,
		"AISEC-L3-": false,
		"AISEC-L4-": false,
		"AISEC-L5-": false,
	}
	for _, c := range AIControls() {
		for prefix := range layers {
			if strings.HasPrefix(c.ControlID, prefix) {
				layers[prefix] = true
			}
		}
	}
	for prefix, ok := range layers {
		if !ok {
			t.Errorf("no AI controls cover layer prefix %q", prefix)
		}
	}
}

func TestAIControlsCoverAllOWASPLLMTop10(t *testing.T) {
	want := map[string]bool{}
	for i := 1; i <= 10; i++ {
		want[fakeOWASPID(i)] = false
	}
	for _, c := range AIControls() {
		for _, f := range c.Frameworks {
			if _, ok := want[f]; ok {
				want[f] = true
			}
		}
	}
	for k, ok := range want {
		if !ok {
			t.Errorf("no AI control maps to OWASP framework %q", k)
		}
	}
}

func fakeOWASPID(n int) string {
	if n < 10 {
		return "owasp-llm0" + itoa(n)
	}
	return "owasp-llm" + itoa(n)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [4]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
