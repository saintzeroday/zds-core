package shadowbuilder

import "testing"

func TestIntakeToShadowApp(t *testing.T) {
	sub := IntakeSubmission{
		Submitter:        "jdoe@acme.com",
		Name:             "Commission Calculator",
		Platform:         "replit",
		Runtime:          "python",
		URL:              "https://acme-crm.replit.app",
		ConnectedSystems: []string{"Salesforce", "OpenAI"},
		HandlesSensitive: true,
		Public:           true,
		HasAuth:          false,
	}
	app := sub.ToShadowApp(DefaultRiskWeights())

	if app.Source != SourceIntake {
		t.Errorf("source = %q, want intake", app.Source)
	}
	if app.Confidence != ConfidenceCorporate {
		t.Errorf("confidence = %q, want corporate", app.Confidence)
	}
	if app.Owner != "jdoe@acme.com" {
		t.Errorf("owner = %q, want submitter", app.Owner)
	}
	if app.AuthPosture != AuthOpen {
		t.Errorf("auth posture = %q, want open (public, no auth)", app.AuthPosture)
	}
	kinds := map[string]bool{}
	for _, c := range app.ConnectedSystems {
		kinds[c.Kind] = true
	}
	if !kinds["crm"] || !kinds["ai_api"] {
		t.Errorf("kinds = %v, want crm and ai_api", kinds)
	}
}

// A self-report and a scanner finding about the same app must reconcile to one
// logical record through the shared correlation engine.
func TestIntakeReconcilesWithScannerFinding(t *testing.T) {
	scanner := &ShadowApp{
		Source: SourceExternal, URL: "https://acme-crm.replit.app",
		Reachability: ReachReachable, AuthPosture: AuthDefaultAdmin,
	}
	intake := IntakeSubmission{
		Submitter: "jdoe", Name: "Acme CRM", Platform: "replit",
		URL: "https://acme-crm.replit.app", HasAuth: true, Public: true,
	}.ToShadowApp(DefaultRiskWeights())

	group := []*ShadowApp{scanner, intake}
	Correlate(group)
	if scanner.CorrelationID != intake.CorrelationID {
		t.Fatalf("intake and scanner did not correlate: %q vs %q",
			scanner.CorrelationID, intake.CorrelationID)
	}

	// Merged view keeps the worst-case auth the scanner actually observed, not
	// the optimistic self-report.
	merged := Merge(group, DefaultRiskWeights())
	if merged.AuthPosture != AuthDefaultAdmin {
		t.Errorf("merged auth = %q, want scanner-observed default_admin", merged.AuthPosture)
	}
	if merged.Owner != "jdoe" {
		t.Errorf("merged owner = %q, want jdoe from intake", merged.Owner)
	}
}
