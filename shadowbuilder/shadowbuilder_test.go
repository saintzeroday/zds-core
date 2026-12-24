package shadowbuilder

import (
	"strings"
	"testing"
	"time"
)

func TestRedactProducesFingerprintsNeverRawSecrets(t *testing.T) {
	secret := "AKIAIOSFODNN7EXAMPLE"
	content := "config = {\n  aws_key = \"" + secret + "\"\n  openai = \"sk-" + strings.Repeat("a", 30) + "\"\n}"

	fps := Redact(content, "config.py")
	if len(fps) < 2 {
		t.Fatalf("Redact found %d fingerprints, want >= 2", len(fps))
	}

	sawAWS := false
	for _, fp := range fps {
		if len(fp.Hash) != 64 {
			t.Errorf("fingerprint hash = %q, want 64-char hex", fp.Hash)
		}
		if len(fp.Last4) > 4 {
			t.Errorf("Last4 = %q, want <= 4 chars", fp.Last4)
		}
		if fp.Source != "config.py" {
			t.Errorf("Source = %q, want config.py", fp.Source)
		}
		// The full raw secret must never survive in ANY fingerprint field.
		if fp.Hash == secret || fp.Last4 == secret || fp.Type == secret {
			t.Errorf("raw secret leaked into fingerprint %+v", fp)
		}
		if fp.Type == "aws_access_key" {
			sawAWS = true
			if fp.Last4 != "MPLE" {
				t.Errorf("aws Last4 = %q, want MPLE", fp.Last4)
			}
		}
	}
	if !sawAWS {
		t.Error("expected an aws_access_key fingerprint")
	}
}

func TestRedactNoFalsePositiveOnCleanContent(t *testing.T) {
	if fps := Redact("just some harmless text with the word password near nothing useful", "readme.md"); len(fps) != 0 {
		// "password near nothing" has no = / : assignment so should not match generic_secret
		t.Errorf("Redact on clean content = %d fingerprints, want 0", len(fps))
	}
}

func TestRiskWeightingCriticalWorstCase(t *testing.T) {
	w := DefaultRiskWeights()
	// public + sensitive-surface + default-admin -> critical
	app := &ShadowApp{
		Reachability:     ReachReachable,
		AuthPosture:      AuthDefaultAdmin,
		SensitiveSurface: true,
	}
	w.Score(app)
	if app.RiskTier != RiskCritical {
		t.Errorf("worst-case tier = %q (score %d), want critical", app.RiskTier, app.RiskScore)
	}
}

func TestRiskWeightingThrowawayLow(t *testing.T) {
	w := DefaultRiskWeights()
	// unreachable throwaway, no creds, no data, but ungoverned
	app := &ShadowApp{
		Reachability: ReachUnreachable,
		AuthPosture:  AuthLoginWall,
	}
	w.Score(app)
	if app.RiskTier != RiskLow && app.RiskTier != RiskInfo {
		t.Errorf("throwaway tier = %q (score %d), want low or info", app.RiskTier, app.RiskScore)
	}
}

func TestRiskWeightsConfigurable(t *testing.T) {
	app := &ShadowApp{Reachability: ReachReachable}
	zero := RiskWeights{} // all weights 0
	if zero.Score(app); app.RiskScore != 0 {
		t.Errorf("zero-weight score = %d, want 0", app.RiskScore)
	}
	heavy := RiskWeights{PublicReachable: 100}
	if heavy.Score(app); app.RiskScore != 100 {
		t.Errorf("heavy-weight score = %d, want 100", app.RiskScore)
	}
}

func TestCorrelateMergesAcrossSources(t *testing.T) {
	// External scanner found an app AND an employee self-reported the same app.
	external := &ShadowApp{Source: SourceExternal, URL: "https://acme-crm.replit.app", Name: ""}
	intake := &ShadowApp{Source: SourceIntake, Submitter: "jdoe", Name: "Acme CRM", Platform: "replit"}
	apps := []*ShadowApp{external, intake}

	Correlate(apps)
	if external.CorrelationID != intake.CorrelationID {
		t.Errorf("correlation IDs differ: external=%q intake=%q, want equal",
			external.CorrelationID, intake.CorrelationID)
	}
	if external.CorrelationID == "" {
		t.Error("correlation id is empty")
	}
}

func TestCorrelateKeepsDistinctAppsSeparate(t *testing.T) {
	a := &ShadowApp{Source: SourceExternal, URL: "https://payroll-tool.vercel.app"}
	b := &ShadowApp{Source: SourceExternal, URL: "https://marketing-site.vercel.app"}
	Correlate([]*ShadowApp{a, b})
	if a.CorrelationID == b.CorrelationID {
		t.Errorf("distinct apps share correlation id %q, want different", a.CorrelationID)
	}
}

func TestMergeUnifiesWorstPosture(t *testing.T) {
	now := time.Now()
	external := &ShadowApp{
		Source: SourceExternal, URL: "https://acme-crm.replit.app",
		Reachability: ReachReachable, AuthPosture: AuthDefaultAdmin,
		SensitiveSurface: true, Confidence: ConfidenceLikely,
		FirstSeen: now.Add(-48 * time.Hour), LastSeen: now.Add(-time.Hour),
		ConnectedSystems: []ConnectedSystem{{Kind: "crm", Identifier: "salesforce.com"}},
	}
	intake := &ShadowApp{
		Source: SourceIntake, Submitter: "jdoe", Name: "Acme CRM", Platform: "replit",
		AuthPosture: AuthLoginWall, Confidence: ConfidenceCorporate,
		FirstSeen: now.Add(-24 * time.Hour), LastSeen: now,
		EmbeddedCredentials: []CredentialFingerprint{{Type: "salesforce_token", Hash: "abc"}},
	}
	group := []*ShadowApp{external, intake}
	Correlate(group)

	merged := Merge(group, DefaultRiskWeights())
	if merged.AuthPosture != AuthDefaultAdmin {
		t.Errorf("merged auth = %q, want worst-case default_admin", merged.AuthPosture)
	}
	if merged.Confidence != ConfidenceCorporate {
		t.Errorf("merged confidence = %q, want corporate", merged.Confidence)
	}
	if !merged.SensitiveSurface {
		t.Error("merged sensitive_surface = false, want true")
	}
	if len(merged.EmbeddedCredentials) != 1 || len(merged.ConnectedSystems) != 1 {
		t.Errorf("merged creds=%d systems=%d, want 1/1", len(merged.EmbeddedCredentials), len(merged.ConnectedSystems))
	}
	if !strings.Contains(merged.Source, "+") {
		t.Errorf("merged source = %q, want combined with +", merged.Source)
	}
	if merged.RiskTier != RiskCritical {
		t.Errorf("merged tier = %q, want critical", merged.RiskTier)
	}
}

func TestDiffClassifiesNewChangedResolved(t *testing.T) {
	prior := []*ShadowApp{
		{Source: SourceExternal, URL: "https://a.replit.app", AuthPosture: AuthLoginWall},
		{Source: SourceExternal, URL: "https://gone.replit.app", AuthPosture: AuthOpen},
	}
	current := []*ShadowApp{
		{Source: SourceExternal, URL: "https://a.replit.app", AuthPosture: AuthDefaultAdmin}, // changed (weakened)
		{Source: SourceExternal, URL: "https://b.replit.app", AuthPosture: AuthOpen},          // new
	}

	res := Diff(prior, current)
	if len(res.New) != 1 || res.New[0].URL != "https://b.replit.app" {
		t.Errorf("New = %+v, want single b.replit.app", res.New)
	}
	if len(res.Changed) != 1 || res.Changed[0].LifecycleState != LifecycleChanged {
		t.Errorf("Changed = %+v, want single changed", res.Changed)
	}
	if len(res.Resolved) != 1 || res.Resolved[0].URL != "https://gone.replit.app" {
		t.Errorf("Resolved = %+v, want single gone.replit.app", res.Resolved)
	}
	// auth weakening should raise a drift event
	foundDrift := false
	for _, d := range res.Drift {
		if d.Kind == DriftAuthWeakened {
			foundDrift = true
		}
	}
	if !foundDrift {
		t.Error("expected auth_weakened drift event")
	}
}

func TestDiffDispositionIsSticky(t *testing.T) {
	prior := []*ShadowApp{{Source: SourceIntake, Submitter: "j", Name: "tool", LifecycleState: LifecycleSanctioned}}
	current := []*ShadowApp{{Source: SourceIntake, Submitter: "j", Name: "tool", LifecycleState: LifecycleSanctioned, AuthPosture: AuthOpen}}
	res := Diff(prior, current)
	for _, c := range res.Changed {
		if c.LifecycleState != LifecycleSanctioned {
			t.Errorf("sanctioned record reverted to %q on diff, want sticky sanctioned", c.LifecycleState)
		}
	}
}

func TestEvaluateSanction(t *testing.T) {
	registry := []SanctionedPath{
		{Platform: "retool", DataCategories: []string{"internal"}, MinAuthStandard: "sso"},
	}
	tests := []struct {
		name     string
		app      *ShadowApp
		eligible bool
	}{
		{"unapproved platform", &ShadowApp{Platform: "replit", AuthPosture: AuthLoginWall}, false},
		{"approved meets bar", &ShadowApp{Platform: "retool", AuthPosture: AuthLoginWall}, true},
		{"approved but open auth", &ShadowApp{Platform: "retool", AuthPosture: AuthOpen}, false},
		{"approved but sensitive data", &ShadowApp{Platform: "retool", AuthPosture: AuthLoginWall, SensitiveSurface: true}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := EvaluateSanction(tc.app, registry)
			if d.Eligible != tc.eligible {
				t.Errorf("EvaluateSanction(%s) eligible = %v, want %v (reasons: %v)",
					tc.name, d.Eligible, tc.eligible, d.Reasons)
			}
		})
	}
}
