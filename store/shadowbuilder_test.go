package store

import (
	"strings"
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/shadowbuilder"
)

func TestMarkStaleIntakeForReview(t *testing.T) {
	db := mustOpen(t)

	// A stale intake app (last seen 40 days ago) and a sanctioned one.
	old := time.Now().Add(-40 * 24 * time.Hour)
	stale := &shadowbuilder.ShadowApp{
		Source: shadowbuilder.SourceIntake, Submitter: "j", Name: "old-tool",
		LifecycleState: shadowbuilder.LifecycleNew, FirstSeen: old, LastSeen: old,
	}
	sanctioned := &shadowbuilder.ShadowApp{
		Source: shadowbuilder.SourceIntake, Submitter: "k", Name: "blessed-tool",
		LifecycleState: shadowbuilder.LifecycleSanctioned, FirstSeen: old, LastSeen: old,
	}
	mustUpsert(t, db, stale)
	mustUpsert(t, db, sanctioned)

	n, err := db.MarkStaleIntakeForReview(1, time.Now().Add(-30*24*time.Hour))
	if err != nil {
		t.Fatalf("MarkStaleIntakeForReview() error = %v", err)
	}
	if n != 1 {
		t.Fatalf("flagged %d, want 1 (sanctioned must be left alone)", n)
	}

	apps, _ := db.ListShadowApps(1, ShadowAppFilter{})
	for _, a := range apps {
		if a.Name == "old-tool" && a.LifecycleState != shadowbuilder.LifecycleChanged {
			t.Errorf("stale app state = %q, want changed", a.LifecycleState)
		}
		if a.Name == "blessed-tool" && a.LifecycleState != shadowbuilder.LifecycleSanctioned {
			t.Errorf("sanctioned app state = %q, want unchanged sanctioned", a.LifecycleState)
		}
	}
}

func TestUpsertShadowAppRoundtripAndDedup(t *testing.T) {
	db := mustOpen(t)

	app := &shadowbuilder.ShadowApp{
		Source:         shadowbuilder.SourceExternal,
		Confidence:     shadowbuilder.ConfidenceCorporate,
		Name:           "Acme CRM",
		Platform:       "replit",
		URL:            "https://acme-crm.replit.app",
		Reachability:   shadowbuilder.ReachReachable,
		AuthPosture:    shadowbuilder.AuthDefaultAdmin,
		RiskScore:      85,
		RiskTier:       shadowbuilder.RiskCritical,
		LifecycleState: shadowbuilder.LifecycleNew,
		ConnectedSystems: []shadowbuilder.ConnectedSystem{
			{Kind: "crm", Identifier: "salesforce.com"},
		},
		EmbeddedCredentials: []shadowbuilder.CredentialFingerprint{
			{Type: "salesforce_token", Last4: "1234", Hash: "deadbeef", Source: "served HTML"},
		},
	}

	id, isNew, err := db.UpsertShadowApp(app)
	if err != nil {
		t.Fatalf("UpsertShadowApp() error = %v", err)
	}
	if !isNew || id == 0 {
		t.Fatalf("UpsertShadowApp() isNew=%v id=%d, want new with id", isNew, id)
	}

	// Second upsert of the same identity must update, not insert.
	app.AuthPosture = shadowbuilder.AuthLoginWall
	_, isNew2, err := db.UpsertShadowApp(app)
	if err != nil {
		t.Fatalf("second UpsertShadowApp() error = %v", err)
	}
	if isNew2 {
		t.Error("second upsert of same identity isNew=true, want false (dedup)")
	}

	apps, err := db.ListShadowApps(1, ShadowAppFilter{})
	if err != nil {
		t.Fatalf("ListShadowApps() error = %v", err)
	}
	if len(apps) != 1 {
		t.Fatalf("ListShadowApps() = %d records, want 1 (deduped)", len(apps))
	}
	got := apps[0]
	if got.AuthPosture != shadowbuilder.AuthLoginWall {
		t.Errorf("auth posture = %q, want updated login_wall", got.AuthPosture)
	}
	if len(got.ConnectedSystems) != 1 || got.ConnectedSystems[0].Identifier != "salesforce.com" {
		t.Errorf("connected systems = %+v, want salesforce.com", got.ConnectedSystems)
	}
	if len(got.EmbeddedCredentials) != 1 || got.EmbeddedCredentials[0].Last4 != "1234" {
		t.Errorf("credentials = %+v, want one fingerprint last4=1234", got.EmbeddedCredentials)
	}
}

// TestStoreNeverPersistsRawSecret verifies the redaction-at-source invariant at
// the persistence boundary: a raw secret handed through Redact must not appear
// anywhere in the stored row.
func TestStoreNeverPersistsRawSecret(t *testing.T) {
	db := mustOpen(t)
	rawSecret := "AKIAIOSFODNN7EXAMPLE"

	app := &shadowbuilder.ShadowApp{
		Source:              shadowbuilder.SourceEndpoint,
		Host:                "WORKSTATION-7",
		Path:                "/home/jdoe/tool",
		EmbeddedCredentials: shadowbuilder.Redact("key="+rawSecret, "config.py"),
	}
	if _, _, err := db.UpsertShadowApp(app); err != nil {
		t.Fatalf("UpsertShadowApp() error = %v", err)
	}

	// Dump the raw embedded_credentials column and assert the secret is absent.
	var blob string
	if err := db.conn.QueryRow(
		`SELECT embedded_credentials FROM shadow_builder_apps WHERE host = ?`,
		"WORKSTATION-7").Scan(&blob); err != nil {
		t.Fatalf("query column: %v", err)
	}
	if strings.Contains(blob, rawSecret) {
		t.Errorf("raw secret found in stored column: %s", blob)
	}
}

func TestShadowAppFilterBySource(t *testing.T) {
	db := mustOpen(t)
	mustUpsert(t, db, &shadowbuilder.ShadowApp{Source: shadowbuilder.SourceExternal, URL: "https://a.replit.app", RiskTier: shadowbuilder.RiskHigh})
	mustUpsert(t, db, &shadowbuilder.ShadowApp{Source: shadowbuilder.SourceIntake, Submitter: "j", Name: "b", RiskTier: shadowbuilder.RiskLow})

	ext, err := db.ListShadowApps(1, ShadowAppFilter{Source: shadowbuilder.SourceExternal})
	if err != nil {
		t.Fatalf("ListShadowApps() error = %v", err)
	}
	if len(ext) != 1 || ext[0].Source != shadowbuilder.SourceExternal {
		t.Errorf("filter by source = %+v, want single external", ext)
	}
}

func TestShadowBuilderRiskWeightsOverride(t *testing.T) {
	db := mustOpen(t)
	// No override -> defaults.
	w, err := db.GetShadowBuilderRiskWeights(1)
	if err != nil {
		t.Fatalf("GetShadowBuilderRiskWeights() error = %v", err)
	}
	if w.DefaultAdmin != shadowbuilder.DefaultRiskWeights().DefaultAdmin {
		t.Errorf("default weights not returned: %+v", w)
	}
	// Persist an override and read it back.
	w.DefaultAdmin = 99
	if err := db.SetShadowBuilderRiskWeights(1, w); err != nil {
		t.Fatalf("SetShadowBuilderRiskWeights() error = %v", err)
	}
	got, err := db.GetShadowBuilderRiskWeights(1)
	if err != nil {
		t.Fatalf("GetShadowBuilderRiskWeights() reload error = %v", err)
	}
	if got.DefaultAdmin != 99 {
		t.Errorf("override DefaultAdmin = %d, want 99", got.DefaultAdmin)
	}
}

func TestSanctionedPathRegistry(t *testing.T) {
	db := mustOpen(t)
	_, err := db.InsertSanctionedPath(&shadowbuilder.SanctionedPath{
		Platform:        "retool",
		DataCategories:  []string{"internal"},
		MinAuthStandard: "sso",
		CreatedBy:       "admin",
	})
	if err != nil {
		t.Fatalf("InsertSanctionedPath() error = %v", err)
	}
	paths, err := db.ListSanctionedPaths(1)
	if err != nil {
		t.Fatalf("ListSanctionedPaths() error = %v", err)
	}
	if len(paths) != 1 || paths[0].Platform != "retool" {
		t.Fatalf("ListSanctionedPaths() = %+v, want single retool", paths)
	}
	if len(paths[0].DataCategories) != 1 || paths[0].DataCategories[0] != "internal" {
		t.Errorf("data categories = %+v, want [internal]", paths[0].DataCategories)
	}
}

func mustUpsert(t *testing.T, db *DB, app *shadowbuilder.ShadowApp) {
	t.Helper()
	if _, _, err := db.UpsertShadowApp(app); err != nil {
		t.Fatalf("UpsertShadowApp() error = %v", err)
	}
}
