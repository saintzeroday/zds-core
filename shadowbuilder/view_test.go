package shadowbuilder

import "testing"

func TestUnifiedViewDedupsAndRollups(t *testing.T) {
	apps := []*ShadowApp{
		// Same app, two sources -> one logical row.
		{Source: SourceExternal, URL: "https://acme-crm.replit.app", Reachability: ReachReachable, AuthPosture: AuthDefaultAdmin, SensitiveSurface: true},
		{Source: SourceIntake, Submitter: "j", Name: "Acme CRM", Platform: "replit", AuthPosture: AuthLoginWall},
		// Distinct sanctioned app.
		{Source: SourceIntake, Submitter: "k", Name: "Status Page", Platform: "vercel", LifecycleState: LifecycleSanctioned, Owner: "k"},
	}

	view := UnifiedView(apps, DefaultRiskWeights())
	if len(view) != 2 {
		t.Fatalf("UnifiedView len = %d, want 2 (one merged + one distinct)", len(view))
	}
	// Highest risk first.
	if view[0].RiskTier != RiskCritical {
		t.Errorf("top app tier = %q, want critical", view[0].RiskTier)
	}

	r := ComputeRollups(view)
	if r.Total != 2 {
		t.Errorf("rollup total = %d, want 2", r.Total)
	}
	if r.Critical != 1 {
		t.Errorf("rollup critical = %d, want 1", r.Critical)
	}
	if r.Sanctioned != 1 {
		t.Errorf("rollup sanctioned = %d, want 1", r.Sanctioned)
	}
	if r.PublicReachable != 1 {
		t.Errorf("rollup public reachable = %d, want 1", r.PublicReachable)
	}
}
