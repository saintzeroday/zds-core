package intelligence

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/easm"
)

func TestSavedEASMProjection(t *testing.T) {
	raw, err := os.ReadFile("testdata/shodan.json")
	if err != nil {
		t.Fatal(err)
	}
	a := easm.ExternalAsset{ID: 7, TenantID: 1, Type: easm.AssetIPAddress, IPAddress: "203.0.113.42", Hostname: "example.test", ShodanData: string(raw), Source: "shodan_enrichment", LastSeen: time.Now()}
	g, h, err := ProjectEASM(a, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(g.Entities) < 10 || len(g.Findings) != 2 || h == "" {
		t.Fatalf("incomplete projection: %d entities %d findings", len(g.Entities), len(g.Findings))
	}
	evidence := map[string]bool{}
	obs := map[string]bool{}
	for _, e := range g.Evidence {
		evidence[e.ID] = true
		if !e.RetrievedAt.IsZero() || e.ImportedAt.IsZero() || len(e.Raw) != 0 {
			t.Fatal("invented retrieval or retained raw response")
		}
	}
	for _, o := range g.Observations {
		obs[o.ID] = true
		if !evidence[o.EvidenceID] || !o.RetrievedAt.IsZero() {
			t.Fatal("broken custody")
		}
	}
	for _, f := range g.Findings {
		if f.Status != Indicated || !obs[f.ObservationID] || !evidence[f.EvidenceID] {
			t.Fatal("invalid indication custody")
		}
	}
	for _, r := range g.Relationships {
		if r.Predicate == "RESOLVES_TO" {
			t.Fatal("invented DNS observation")
		}
	}
	g2, h2, err := ProjectEASM(a, time.Now().Add(time.Hour))
	if err != nil || h != h2 {
		t.Fatal("unstable source identity", err)
	}
	merged := Merge([]Graph{g, g2})
	if len(merged.Observations) != len(g.Observations) || len(merged.Evidence) != len(g.Evidence) {
		t.Fatal("repeat import fabricated history")
	}
	b, _ := json.Marshal(g)
	if strings.Contains(string(b), "data:image") {
		t.Fatal("raw payload leaked")
	}
}

func TestProjectionRejectsInvalidEvidence(t *testing.T) {
	for _, a := range []easm.ExternalAsset{
		{ID: 1, TenantID: 1, IPAddress: "not an ip"},
		{ID: 1, TenantID: 1, IPAddress: "203.0.113.42", ShodanData: `{"ip_str":"8.8.8.8"}`},
		{ID: 1, TenantID: 1, IPAddress: "203.0.113.42", Port: 443, Protocol: "https"},
		{ID: 1, TenantID: 1, ShodanData: strings.Repeat("x", maxResponse+1)},
	} {
		if _, _, err := ProjectEASM(a, time.Now()); err == nil {
			t.Fatal("accepted invalid evidence")
		}
	}
}

func TestChangedSourcePreservesBothClaims(t *testing.T) {
	a := easm.ExternalAsset{ID: 1, TenantID: 1, IPAddress: "203.0.113.42"}
	one, _, err := ProjectEASM(a, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	a.IPAddress = "198.51.100.57"
	two, _, err := ProjectEASM(a, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	g := Merge([]Graph{one, two})
	if len(g.Entities) != 3 || len(g.Observations) != 2 {
		t.Fatal("historical address overwritten")
	}
}

func TestSavedEvidenceTimesAndBounds(t *testing.T) {
	imported := time.Date(2026, 9, 23, 12, 0, 0, 0, time.UTC)
	a := easm.ExternalAsset{ID: 1, TenantID: 1, IPAddress: "203.0.113.42", ShodanData: `{"ip_str":"203.0.113.42","last_update":"malformed","data":[{"port":443,"transport":"tcp","timestamp":"malformed","data":"RAW_BANNER_MUST_NOT_LEAK","vulns":{"CVE-2024-21762":{"verified":true}}}]}`}
	g, _, err := ProjectEASM(a, imported)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range g.Evidence {
		if e.ObservedAt != nil || !e.RetrievedAt.IsZero() || !e.ImportedAt.Equal(imported) {
			t.Fatal("invented time", e)
		}
	}
	for _, o := range g.Observations {
		if o.ObservedAt != nil || !o.RetrievedAt.IsZero() {
			t.Fatal("invented observation time", o)
		}
	}
	b, err := json.Marshal(g)
	if err != nil || strings.Contains(string(b), "RAW_BANNER_MUST_NOT_LEAK") || len(g.Findings) != 1 || g.Findings[0].Status != Indicated {
		t.Fatal("raw banner or validated CVE", err)
	}
	for _, tc := range []struct{ name, raw string }{
		{"banners", `{"ip_str":"203.0.113.42","data":[` + strings.TrimSuffix(strings.Repeat(`{"port":443,"transport":"tcp"},`, 129), ",") + `]}`},
		{"hostnames", `{"ip_str":"203.0.113.42","hostnames":[` + strings.TrimSuffix(strings.Repeat(`"example.test",`, 129), ",") + `]}`},
		{"port", `{"ip_str":"203.0.113.42","data":[{"port":65536,"transport":"tcp"}]}`},
		{"foreign banner", `{"ip_str":"203.0.113.42","data":[{"ip_str":"198.51.100.57","port":443,"transport":"tcp"}]}`},
		{"bytes", strings.Repeat(" ", maxResponse+1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a.ShodanData = tc.raw
			if _, _, err := ProjectEASM(a, imported); err == nil {
				t.Fatal("unbounded or invalid evidence accepted")
			}
		})
	}
}
