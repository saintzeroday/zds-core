package shadowbuilder

import (
	"strings"
	"testing"
	"testing/fstest"
)

func TestScanEndpointRefusesWithoutConsent(t *testing.T) {
	_, err := ScanEndpoint(EndpointConfig{Consented: false, Roots: []string{"/tmp"}}, DefaultRiskWeights())
	if err == nil {
		t.Error("ScanEndpoint without consent returned nil error, want refusal")
	}
}

func TestScanFSDetectsSelfBuiltAppAndRedacts(t *testing.T) {
	rawSecret := "AKIAIOSFODNN7EXAMPLE"
	fsys := fstest.MapFS{
		"crm-tool/requirements.txt": {Data: []byte("customtkinter\nrequests\n")},
		"crm-tool/app.py": {Data: []byte(
			"import customtkinter\n" +
				"AWS_KEY = \"" + rawSecret + "\"\n" +
				"r = requests.get('https://acme.my.salesforce.com/x')\n" +
				"openai = 'https://api.openai.com/v1'\n" +
				"ssn = input('Social Security: ')\n")},
		// noise that must be ignored
		"crm-tool/node_modules/junk/package.json": {Data: []byte(`{"name":"dep"}`)},
		"notes.txt": {Data: []byte("nothing here")},
	}

	apps, err := scanFS(fsys, "/home/jdoe", EndpointConfig{Consented: true, Hostname: "WS-7"}, DefaultRiskWeights())
	if err != nil {
		t.Fatalf("scanFS() error = %v", err)
	}
	if len(apps) != 1 {
		t.Fatalf("scanFS() found %d apps, want 1", len(apps))
	}
	app := apps[0]

	if app.Source != SourceEndpoint {
		t.Errorf("source = %q, want endpoint", app.Source)
	}
	if app.Host != "WS-7" {
		t.Errorf("host = %q, want WS-7", app.Host)
	}
	if !strings.Contains(app.Path, "crm-tool") {
		t.Errorf("path = %q, want it to include crm-tool", app.Path)
	}
	if app.Reachability != ReachNotApplicable {
		t.Errorf("reachability = %q, want n/a", app.Reachability)
	}

	// Credential must be present but redacted.
	if len(app.EmbeddedCredentials) == 0 {
		t.Fatal("no embedded credential fingerprint, want one")
	}
	for _, fp := range app.EmbeddedCredentials {
		if strings.Contains(fp.Hash, rawSecret) || fp.Last4 == rawSecret {
			t.Errorf("raw secret leaked into fingerprint: %+v", fp)
		}
	}

	// Connected systems should include the AI API and the CRM.
	kinds := map[string]bool{}
	for _, c := range app.ConnectedSystems {
		kinds[c.Kind] = true
	}
	if !kinds["ai_api"] || !kinds["crm"] {
		t.Errorf("connected system kinds = %v, want ai_api and crm", kinds)
	}
	if !app.SensitiveSurface {
		t.Error("sensitive surface = false, want true (SSN prompt)")
	}
}

func TestScanFSIgnoresDependencyDirs(t *testing.T) {
	fsys := fstest.MapFS{
		"node_modules/express/package.json": {Data: []byte(`{"name":"express"}`)},
		".venv/site-packages/requirements.txt": {Data: []byte("flask")},
		"readme.md": {Data: []byte("# project")},
	}
	apps, err := scanFS(fsys, "/root", EndpointConfig{Consented: true, Hostname: "h"}, DefaultRiskWeights())
	if err != nil {
		t.Fatalf("scanFS() error = %v", err)
	}
	if len(apps) != 0 {
		t.Errorf("scanFS() found %d apps in dependency dirs, want 0", len(apps))
	}
}
