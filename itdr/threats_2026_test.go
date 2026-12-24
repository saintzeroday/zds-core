package itdr

import (
	"testing"
	"time"
)

func TestITDR2026IdentityThreats(t *testing.T) {
	t.Run("device code phishing from unfamiliar IP", func(t *testing.T) {
		d := NewDetector()
		now := time.Now()
		d.RecordEvent(&IdentityEvent{
			TenantID: 1, UserID: "alice", Category: CategoryAuthentication,
			Action: "login", SourceIP: "198.51.100.10", Success: true, Timestamp: now.Add(-5 * time.Minute),
		})
		alert := d.RecordEvent(&IdentityEvent{
			TenantID: 1, UserID: "alice", Category: CategoryAuthentication,
			Action: "device_code_login", SourceIP: "203.0.113.99", Success: true,
			Metadata:  map[string]string{"grant_type": "device_code"},
			Timestamp: now,
		})
		if alert == nil || alert.ThreatType != ThreatDeviceCodePhishing {
			t.Errorf("RecordEvent(device_code_login) = %+v, want %q", alert, ThreatDeviceCodePhishing)
		}
	})

	t.Run("benign device code login from known IP", func(t *testing.T) {
		d := NewDetector()
		now := time.Now()
		d.RecordEvent(&IdentityEvent{
			TenantID: 1, UserID: "alice", Category: CategoryAuthentication,
			Action: "login", SourceIP: "198.51.100.10", Success: true, Timestamp: now.Add(-5 * time.Minute),
		})
		alert := d.RecordEvent(&IdentityEvent{
			TenantID: 1, UserID: "alice", Category: CategoryAuthentication,
			Action: "device_code_login", SourceIP: "198.51.100.10", Success: true,
			Metadata:  map[string]string{"grant_type": "device_code"},
			Timestamp: now,
		})
		if alert != nil {
			t.Errorf("RecordEvent(known IP device code) = %+v, want nil", alert)
		}
	})

	t.Run("rogue passkey enrollment from unfamiliar IP", func(t *testing.T) {
		d := NewDetector()
		now := time.Now()
		d.RecordEvent(&IdentityEvent{
			TenantID: 1, UserID: "bob", Category: CategoryAuthentication,
			Action: "login", SourceIP: "198.51.100.20", Success: true, Timestamp: now.Add(-10 * time.Minute),
		})
		alert := d.RecordEvent(&IdentityEvent{
			TenantID: 1, UserID: "bob", Category: CategoryAccountLifecycle,
			Action: "passkey_register", SourceIP: "203.0.113.77", Success: true,
			Metadata:  map[string]string{"mfa_method": "fido2_passkey"},
			Timestamp: now,
		})
		if alert == nil || alert.ThreatType != ThreatRogueMFAEnrollment {
			t.Errorf("RecordEvent(passkey_register) = %+v, want %q", alert, ThreatRogueMFAEnrollment)
		}
	})

	t.Run("approved IT passkey enrollment ignored", func(t *testing.T) {
		d := NewDetector()
		alert := d.RecordEvent(&IdentityEvent{
			TenantID: 1, UserID: "bob", Category: CategoryAccountLifecycle,
			Action: "passkey_register", SourceIP: "198.51.100.20", Success: true,
			Metadata:  map[string]string{"approved_it_ticket": "true", "mfa_method": "fido2_passkey"},
			Timestamp: time.Now(),
		})
		if alert != nil {
			t.Errorf("RecordEvent(approved IT passkey) = %+v, want nil", alert)
		}
	})

	t.Run("high-privilege third-party OAuth consent", func(t *testing.T) {
		d := NewDetector()
		alert := d.RecordEvent(&IdentityEvent{
			TenantID: 1, UserID: "carol", Category: CategoryPrivilegeChange,
			Action: "oauth_consent", SourceIP: "198.51.100.30", Success: true,
			Metadata:  map[string]string{"app_name": "QuickDocs Sync", "scopes": "offline_access Mail.Read Files.Read.All"},
			Timestamp: time.Now(),
		})
		if alert == nil || alert.ThreatType != ThreatOAuthAbuse {
			t.Errorf("RecordEvent(oauth_consent) = %+v, want %q", alert, ThreatOAuthAbuse)
		}
	})

	t.Run("post-reset refresh token replay from different IP", func(t *testing.T) {
		d := NewDetector()
		now := time.Now()
		d.RecordEvent(&IdentityEvent{
			TenantID: 1, UserID: "dave", Category: CategoryAccountLifecycle,
			Action: "password_reset", SourceIP: "198.51.100.40", Success: true, Timestamp: now.Add(-2 * time.Minute),
		})
		alert := d.RecordEvent(&IdentityEvent{
			TenantID: 1, UserID: "dave", Category: CategoryAuthentication,
			Action: "token_refresh", SourceIP: "203.0.113.55", Success: true,
			Metadata:  map[string]string{"auth_method": "refresh_token"},
			Timestamp: now,
		})
		if alert == nil || alert.ThreatType != ThreatPostResetTokenReplay {
			t.Errorf("RecordEvent(post-reset token_refresh) = %+v, want %q", alert, ThreatPostResetTokenReplay)
		}
	})
}
