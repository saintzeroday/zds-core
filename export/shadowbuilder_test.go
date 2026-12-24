package export

import (
	"strings"
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/shadowbuilder"
)

func TestRenderMarkdownReport(t *testing.T) {
	view := []*shadowbuilder.ShadowApp{
		{
			Name: "Acme CRM", Source: "external+intake", Platform: "replit",
			URL: "https://acme-crm.replit.app", AuthPosture: shadowbuilder.AuthDefaultAdmin,
			RiskScore: 90, RiskTier: shadowbuilder.RiskCritical, LifecycleState: shadowbuilder.LifecycleNew,
		},
	}
	rollups := shadowbuilder.ComputeRollups(view)
	report := GenerateShadowBuilderReport("Acme Corp", time.Unix(0, 0).UTC(), view, rollups,
		[]shadowbuilder.SanctionedPath{{Platform: "retool", DataCategories: []string{"internal"}, MinAuthStandard: "sso"}},
		ShadowBuilderCoverage{ExternalScanned: true, EndpointScanned: false, IntakeOpen: true})

	md := report.RenderMarkdown()

	for _, want := range []string{
		"Shadow Builder Governance Audit",
		"Acme Corp",
		"1. Discover",
		"2. Map",
		"3. Establish a sanctioned path",
		"4. Make it continuous",
		"Coverage caveat",
		"Acme CRM",
		"retool",
		"auth gate", // remediation for default-admin
	} {
		if !strings.Contains(md, want) {
			t.Errorf("report markdown missing %q", want)
		}
	}
	// Coverage honesty: endpoint not scanned must be flagged.
	if !strings.Contains(md, "not scanned") {
		t.Error("report should flag the un-scanned endpoint slice")
	}
}
