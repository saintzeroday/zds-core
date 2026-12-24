package egress

import (
	"bytes"
	"testing"

	"github.com/saintzeroday/zds-core/pkg/modelrouter"
)

func TestLoopbackPrivacyPolicy(t *testing.T) {
	for _, tc := range []struct {
		name         string
		class        modelrouter.Classification
		note, action string
		denied       bool
	}{
		{"public", modelrouter.ClassificationPublic, "public note", "allow", false},
		{"internal", modelrouter.ClassificationInternal, "ordinary note", "allow", false},
		{"confidential", modelrouter.ClassificationConfidential, "private person name", "redact", false},
		{"customer", modelrouter.ClassificationCustomer, "customer address", "redact", false},
		{"restricted", modelrouter.ClassificationRestricted, "", "deny", true},
		{"offline", modelrouter.ClassificationOfflineOnly, "", "deny", true},
		{"unknown", "BIOMETRIC", "sensitive value", "deny", true},
		{"secret", modelrouter.ClassificationPublic, "-----BEGIN PRIVATE KEY-----\nsecret\n-----END PRIVATE KEY-----", "deny", true},
		{"secret before redact", modelrouter.ClassificationConfidential, "-----BEGIN PRIVATE KEY-----\nsecret\n-----END PRIVATE KEY-----", "deny", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, d, err := PrepareLoopbackConfig(tc.class, true, tc.note)
			if (err != nil) != tc.denied || d.Action != tc.action {
				t.Fatalf("raw=%q decision=%+v error=%v", raw, d, err)
			}
			if tc.denied {
				if raw != nil || d.Digest != "" {
					t.Fatal("denial retained payload")
				}
				return
			}
			if d.Digest == "" {
				t.Fatal("missing sanitized digest")
			}
			c, err := DecodeLoopbackConfig(raw)
			if err != nil || !c.Secure {
				t.Fatalf("decode: %v", err)
			}
			if tc.action == "redact" && (c.Note != "[redacted]" || bytes.Contains(raw, []byte(tc.note))) {
				t.Fatal("sensitive note leaked")
			}
		})
	}
}
func TestLoopbackPayloadStrictness(t *testing.T) {
	for _, raw := range []string{`{}`, `{"secure":true,"secure":false}`, `{"secure":true,"extra":"x"}`, `{"secure":true} trailing`, `{"secure":"true"}`, `{"secure":true,"note":""}`, "{\"secure\":true}\n"} {
		if _, err := DecodeLoopbackConfig([]byte(raw)); err == nil {
			t.Fatalf("accepted %q", raw)
		}
	}
}
