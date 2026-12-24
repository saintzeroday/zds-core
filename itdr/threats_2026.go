package itdr

import (
	"fmt"
	"strings"
	"time"
)

var highRiskOAuthScopes = []string{
	"mail.read",
	"mail.readwrite",
	"mail.send",
	"files.read.all",
	"files.readwrite.all",
	"directory.readwrite.all",
	"rolemanagement.readwrite.directory",
	"application.readwrite.all",
	"sites.fullcontrol.all",
	"user.readwrite.all",
}

// detectDeviceCodePhishing catches OAuth device-code grant flows originating
// from an IP address that has no prior authenticated history for the user.
func detectDeviceCodePhishing(d *Detector, evt *IdentityEvent) *IdentityAlert {
	if !evt.Success {
		return nil
	}
	action := strings.ToLower(evt.Action)
	grant := strings.ToLower(evt.Metadata["grant_type"])
	if grant != "device_code" && !strings.Contains(action, "device_code") {
		return nil
	}
	if evt.SourceIP == "" {
		return nil
	}

	key := userKey(evt.TenantID, evt.UserID)
	prior := d.events[key]
	seenBefore := false
	hasPriorHistory := false
	for _, prev := range prior {
		if prev == evt {
			continue
		}
		if prev.Success && prev.SourceIP != "" {
			hasPriorHistory = true
			if prev.SourceIP == evt.SourceIP {
				seenBefore = true
				break
			}
		}
	}
	// If the user has prior known IPs and this device-code flow comes from an
	// unfamiliar IP (or metadata explicitly flags an anomalous ASN), alert.
	if (!hasPriorHistory && evt.Metadata["anomalous_asn"] != "true") || seenBefore {
		return nil
	}

	return &IdentityAlert{
		TenantID:    evt.TenantID,
		UserID:      evt.UserID,
		ThreatType:  ThreatDeviceCodePhishing,
		Severity:    "high",
		Description: fmt.Sprintf("OAuth device-code login for %s from unfamiliar IP %s", evt.UserID, evt.SourceIP),
		Evidence:    []string{fmt.Sprintf("action=%s", evt.Action), fmt.Sprintf("source_ip=%s", evt.SourceIP)},
		RiskScore:   85,
		CreatedAt:   time.Now(),
	}
}

// detectRogueMFAEnrollment flags new MFA device, passkey, or FIDO2 method
// registrations performed outside approved IT enrollment flows or from an
// unfamiliar IP address.
func detectRogueMFAEnrollment(d *Detector, evt *IdentityEvent) *IdentityAlert {
	if !evt.Success {
		return nil
	}
	action := strings.ToLower(evt.Action)
	isMFAEnroll := strings.Contains(action, "mfa_register") ||
		strings.Contains(action, "mfa_enroll") ||
		strings.Contains(action, "passkey_register") ||
		strings.Contains(action, "fido2_register") ||
		strings.Contains(action, "security_info_registered")
	if !isMFAEnroll {
		return nil
	}
	if strings.EqualFold(evt.Metadata["approved_it_ticket"], "true") {
		return nil
	}

	key := userKey(evt.TenantID, evt.UserID)
	prior := d.events[key]
	knownIP := false
	hasPrior := false
	for _, prev := range prior {
		if prev == evt {
			continue
		}
		if prev.Success && prev.SourceIP != "" {
			hasPrior = true
			if prev.SourceIP == evt.SourceIP {
				knownIP = true
				break
			}
		}
	}
	if hasPrior && knownIP && evt.Metadata["unmanaged_device"] != "true" {
		return nil
	}

	method := evt.Metadata["mfa_method"]
	if method == "" {
		method = evt.Action
	}
	return &IdentityAlert{
		TenantID:    evt.TenantID,
		UserID:      evt.UserID,
		ThreatType:  ThreatRogueMFAEnrollment,
		Severity:    "critical",
		Description: fmt.Sprintf("Unapproved MFA/passkey registration (%s) for %s from %s", method, evt.UserID, evt.SourceIP),
		Evidence:    []string{fmt.Sprintf("action=%s", evt.Action), fmt.Sprintf("method=%s", method), fmt.Sprintf("source_ip=%s", evt.SourceIP)},
		RiskScore:   90,
		CreatedAt:   time.Now(),
	}
}

// detectOAuthAbuse catches third-party OAuth application consents requesting
// high-privilege mail, file, or directory permissions.
func detectOAuthAbuse(_ *Detector, evt *IdentityEvent) *IdentityAlert {
	if !evt.Success {
		return nil
	}
	action := strings.ToLower(evt.Action)
	if !strings.Contains(action, "oauth_consent") && !strings.Contains(action, "app_consent") && !strings.Contains(action, "consent_grant") {
		return nil
	}
	if strings.EqualFold(evt.Metadata["verified_first_party"], "true") {
		return nil
	}

	scopesRaw := strings.ToLower(evt.Metadata["scopes"])
	var matched []string
	for _, s := range highRiskOAuthScopes {
		if strings.Contains(scopesRaw, s) {
			matched = append(matched, s)
		}
	}
	if len(matched) == 0 {
		return nil
	}

	appName := evt.Metadata["app_name"]
	if appName == "" {
		appName = "unknown_app"
	}
	return &IdentityAlert{
		TenantID:    evt.TenantID,
		UserID:      evt.UserID,
		ThreatType:  ThreatOAuthAbuse,
		Severity:    "high",
		Description: fmt.Sprintf("High-privilege OAuth consent granted to %q by %s (%s)", appName, evt.UserID, strings.Join(matched, ", ")),
		Evidence:    append([]string{fmt.Sprintf("app=%s", appName)}, matched...),
		RiskScore:   85,
		CreatedAt:   time.Now(),
	}
}

// detectPostResetTokenReplay detects session or refresh token reuse from a
// different IP after a recent password reset, indicating persistent stolen
// tokens that survived credential rotation.
func detectPostResetTokenReplay(d *Detector, evt *IdentityEvent) *IdentityAlert {
	if !evt.Success {
		return nil
	}
	action := strings.ToLower(evt.Action)
	if !strings.Contains(action, "token_refresh") && !strings.Contains(action, "session_replay") && evt.Metadata["auth_method"] != "refresh_token" {
		return nil
	}
	if evt.SourceIP == "" {
		return nil
	}

	key := userKey(evt.TenantID, evt.UserID)
	prior := d.events[key]
	var resetEvt *IdentityEvent
	for _, prev := range prior {
		if prev == evt {
			continue
		}
		pa := strings.ToLower(prev.Action)
		if strings.Contains(pa, "password_reset") || strings.Contains(pa, "password_change") {
			if evt.Timestamp.Sub(prev.Timestamp) >= 0 && evt.Timestamp.Sub(prev.Timestamp) <= 30*time.Minute {
				resetEvt = prev
			}
		}
	}
	if resetEvt == nil {
		return nil
	}
	if resetEvt.SourceIP != "" && resetEvt.SourceIP == evt.SourceIP {
		return nil
	}

	return &IdentityAlert{
		TenantID:    evt.TenantID,
		UserID:      evt.UserID,
		ThreatType:  ThreatPostResetTokenReplay,
		Severity:    "critical",
		Description: fmt.Sprintf("Refresh token replayed for %s from %s after password reset from %s", evt.UserID, evt.SourceIP, resetEvt.SourceIP),
		Evidence:    []string{fmt.Sprintf("reset_ip=%s", resetEvt.SourceIP), fmt.Sprintf("replay_ip=%s", evt.SourceIP)},
		RiskScore:   95,
		CreatedAt:   time.Now(),
	}
}
