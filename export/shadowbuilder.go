// shadowbuilder.go generates the client-facing Shadow Builder audit report — the
// "free audit" deliverable you hand a prospect. It is organized around the four
// article moves (discover, map, establish a sanctioned path, make it continuous)
// and is honest about coverage: it states which slices were actually scanned vs.
// which rely on self-report intake.
package export

import (
	"fmt"
	"html"
	"sort"
	"strings"
	"time"

	"github.com/saintzeroday/zds-core/shadowbuilder"
)

// ShadowBuilderCoverage records which discovery slices ran, so the report can
// state its own limits rather than implying total coverage.
type ShadowBuilderCoverage struct {
	ExternalScanned bool // perimeter scan ran against authorized domains
	EndpointScanned bool // endpoint agent ran on consented machines
	IntakeOpen      bool // self-service intake portal is live
}

// ShadowBuilderReport is the structured audit deliverable.
type ShadowBuilderReport struct {
	TenantName  string                     `json:"tenant_name"`
	GeneratedAt time.Time                  `json:"generated_at"`
	Rollups     shadowbuilder.Rollups      `json:"rollups"`
	Apps        []*shadowbuilder.ShadowApp `json:"apps"`
	Sanctioned  []shadowbuilder.SanctionedPath `json:"sanctioned_paths"`
	Coverage    ShadowBuilderCoverage      `json:"coverage"`
}

// GenerateShadowBuilderReport assembles the report from the unified view.
func GenerateShadowBuilderReport(tenantName string, generatedAt time.Time,
	view []*shadowbuilder.ShadowApp, rollups shadowbuilder.Rollups,
	sanctioned []shadowbuilder.SanctionedPath, coverage ShadowBuilderCoverage) *ShadowBuilderReport {
	return &ShadowBuilderReport{
		TenantName:  tenantName,
		GeneratedAt: generatedAt,
		Rollups:     rollups,
		Apps:        view,
		Sanctioned:  sanctioned,
		Coverage:    coverage,
	}
}

// RenderMarkdown renders the report as a client-ready Markdown document.
func (r *ShadowBuilderReport) RenderMarkdown() string {
	var b strings.Builder
	w := func(format string, a ...interface{}) { fmt.Fprintf(&b, format, a...) }

	w("# Shadow Builder Governance Audit\n\n")
	w("**Organization:** %s  \n", r.TenantName)
	w("**Generated:** %s\n\n", r.GeneratedAt.Format("2006-01-02 15:04 MST"))

	// 1. Discover
	w("## 1. Discover — what we found\n\n")
	w("We inventoried applications employees built and wired to production systems ")
	w("without IT in the loop. We are inventorying, not auditing.\n\n")
	w("| Metric | Count |\n|---|---|\n")
	w("| Total apps | %d |\n", r.Rollups.Total)
	w("| Critical risk | %d |\n", r.Rollups.Critical)
	w("| High risk | %d |\n", r.Rollups.High)
	w("| Public / internet-reachable | %d |\n", r.Rollups.PublicReachable)
	w("| Holding production credentials | %d |\n", r.Rollups.ProdCredentialed)
	w("| Already sanctioned | %d |\n", r.Rollups.Sanctioned)
	w("| Flagged for review | %d |\n\n", r.Rollups.Flagged)

	// 2. Map
	w("## 2. Map — the inventory\n\n")
	if len(r.Apps) == 0 {
		w("_No apps discovered in the slices scanned._\n\n")
	} else {
		w("| App | Source | Platform | Risk | Auth | Lifecycle | Remediation |\n")
		w("|---|---|---|---|---|---|---|\n")
		for _, a := range r.Apps {
			w("| %s | %s | %s | %s (%d) | %s | %s | %s |\n",
				mdEscape(displayName(a)), a.Source, mdEscape(a.Platform),
				a.RiskTier, a.RiskScore, a.AuthPosture, a.LifecycleState,
				remediation(a))
		}
		w("\n")
	}

	// 3. Sanctioned path
	w("## 3. Establish a sanctioned path\n\n")
	if len(r.Sanctioned) == 0 {
		w("_No sanctioned-path registry defined yet. Define approved platforms, ")
		w("acceptable data categories, and a minimum authentication standard so ")
		w("builders have a safe, fast way to ship._\n\n")
	} else {
		w("Approved platforms builders can use today:\n\n")
		w("| Platform | Acceptable data | Minimum auth |\n|---|---|---|\n")
		for _, s := range r.Sanctioned {
			w("| %s | %s | %s |\n", mdEscape(s.Platform),
				mdEscape(strings.Join(s.DataCategories, ", ")), mdEscape(s.MinAuthStandard))
		}
		w("\n")
	}

	// 4. Continuous + coverage caveat
	w("## 4. Make it continuous\n\n")
	w("Coverage is never \"done\" — this view reflects current state, not a ")
	w("one-time snapshot. Recurring scans diff against prior state and alert on ")
	w("high/critical drift (e.g. a login-walled app going default-admin, or a new ")
	w("production credential appearing).\n\n")

	w("### Coverage caveat\n\n")
	w("This audit covers the slices below. Anything outside them relies on builder ")
	w("self-report via intake:\n\n")
	w("- **Perimeter / published-to-web:** %s\n", covered(r.Coverage.ExternalScanned))
	w("- **Managed endpoints (agent):** %s\n", covered(r.Coverage.EndpointScanned))
	w("- **BYOD / contractor / personal devices:** %s\n\n", intakeNote(r.Coverage.IntakeOpen))

	return b.String()
}

func displayName(a *shadowbuilder.ShadowApp) string {
	switch {
	case a.Name != "":
		return a.Name
	case a.URL != "":
		return a.URL
	case a.Host != "":
		return a.Host + a.Path
	default:
		return a.Submitter
	}
}

// remediation returns the most important next action for an app, derived from
// its posture — the per-finding remediation the report promises.
func remediation(a *shadowbuilder.ShadowApp) string {
	switch {
	case a.AuthPosture == shadowbuilder.AuthDefaultAdmin:
		return "Put an auth gate in front of the admin surface immediately"
	case a.HasProdCredentials() && a.Reachability == shadowbuilder.ReachReachable:
		return "Rotate exposed credentials; move secrets server-side"
	case a.SensitiveSurface && a.AuthPosture != shadowbuilder.AuthLoginWall:
		return "Restrict access; sensitive data without a login wall"
	case a.TouchesCorporateSystem() && a.Owner == "":
		return "Assign an owner; bring under a sanctioned path"
	case a.LifecycleState == shadowbuilder.LifecycleSanctioned:
		return "Sanctioned — monitor for drift"
	default:
		return "Review and classify"
	}
}

func covered(b bool) string {
	if b {
		return "✅ scanned"
	}
	return "⚠️ not scanned — relies on intake"
}

func intakeNote(open bool) string {
	if open {
		return "covered by self-service intake (portal live)"
	}
	return "⚠️ no intake portal yet — blind spot"
}

func mdEscape(s string) string {
	return strings.ReplaceAll(s, "|", "\\|")
}

// SortAppsByRisk returns the apps sorted by risk score descending (helper for
// callers that build their own views).
func SortAppsByRisk(apps []*shadowbuilder.ShadowApp) {
	sort.SliceStable(apps, func(i, j int) bool { return apps[i].RiskScore > apps[j].RiskScore })
}

// RenderHTML renders the report as a self-contained, print-ready HTML document
// in the Zero Day Security brand (deep navy + teal). It opens in any browser and
// prints cleanly to PDF — this is the artifact you hand a prospect.
func (r *ShadowBuilderReport) RenderHTML() string {
	var b strings.Builder
	w := func(format string, a ...interface{}) { fmt.Fprintf(&b, format, a...) }
	esc := html.EscapeString

	w(`<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">`)
	w(`<meta name="viewport" content="width=device-width, initial-scale=1">`)
	w(`<title>Shadow Builder Audit — %s</title>`, esc(r.TenantName))
	w(`<style>
:root{--ink:#070b16;--ink2:#0b1120;--card:#18233a;--rule:#243049;--text:#e6e6ea;--muted:#86868b;
--teal:#34d399;--crit:#ef4444;--high:#f5a623;--med:#facc15;--low:#34d399;}
*{box-sizing:border-box}
body{margin:0;background:#fff;color:#15161a;font:15px/1.55 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif}
.wrap{max-width:880px;margin:0 auto;padding:0 32px 64px}
header{background:var(--ink);color:var(--text);margin:0 -9999px 40px;padding:48px 9999px 40px}
header .inner{max-width:880px;margin:0 auto;padding:0 32px}
.eyebrow{color:var(--teal);font:600 12px/1 ui-monospace,Menlo,monospace;letter-spacing:.12em;text-transform:uppercase;margin:0 0 14px}
h1{font-size:34px;letter-spacing:-.02em;margin:0 0 10px;font-weight:700}
.sub{color:var(--muted);margin:0;font-size:15px}
h2{font-size:22px;letter-spacing:-.01em;margin:42px 0 8px;border-bottom:2px solid var(--ink);padding-bottom:8px}
h2 .n{color:var(--teal)}
.lead{color:#3a3d45;margin:0 0 18px}
.cards{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:8px 0 4px}
.card{border:1px solid #e3e6ec;border-radius:12px;padding:14px 16px}
.card .lbl{font-size:12px;color:var(--muted);margin:0 0 6px}
.card .val{font-size:28px;font-weight:700;font-variant-numeric:tabular-nums;line-height:1}
.crit{color:var(--crit)}.high{color:var(--high)}.med{color:#b8860b}.ok{color:#179a6e}
table{width:100%%;border-collapse:collapse;margin:6px 0 8px;font-size:13.5px}
th{text-align:left;color:var(--muted);font-weight:600;border-bottom:2px solid #e3e6ec;padding:8px 10px}
td{border-bottom:1px solid #eef0f4;padding:9px 10px;vertical-align:top}
.pill{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:600}
.pill.crit{background:#fdeaea;color:var(--crit)}.pill.high{background:#fdf3e3;color:#b9770f}
.pill.med{background:#fefbe6;color:#9a7d0a}.pill.low{background:#e9f8f1;color:#179a6e}.pill.info{background:#eef0f4;color:#5b6270}
.mono{font:12px/1.4 ui-monospace,Menlo,monospace;color:#5b6270;word-break:break-all}
.cov{border:1px solid #e3e6ec;border-radius:12px;padding:14px 18px;margin:10px 0}
.cov li{margin:4px 0}
.empty{color:var(--muted);padding:18px 0;text-align:center}
footer{margin-top:48px;padding-top:18px;border-top:1px solid #e3e6ec;color:var(--muted);font-size:12.5px}
@media print{header{margin:0 0 28px;padding:32px}.wrap{padding:0 0 24px}body{font-size:12.5px}}
</style></head><body>`)

	// Header
	w(`<header><div class="inner"><p class="eyebrow">Zero Day Security · Shadow Builder Governance</p>`)
	w(`<h1>Shadow Builder Audit</h1>`)
	w(`<p class="sub">%s &nbsp;·&nbsp; %s</p></div></header>`,
		esc(r.TenantName), r.GeneratedAt.Format("January 2, 2006"))
	w(`<div class="wrap">`)

	// 1. Discover
	w(`<h2><span class="n">1.</span> Discover — what we found</h2>`)
	w(`<p class="lead">Applications employees built and wired to production systems without IT in the loop. We are inventorying, not auditing.</p>`)
	w(`<div class="cards">`)
	w(`<div class="card"><p class="lbl">Total apps</p><p class="val">%d</p></div>`, r.Rollups.Total)
	w(`<div class="card"><p class="lbl">Critical</p><p class="val crit">%d</p></div>`, r.Rollups.Critical)
	w(`<div class="card"><p class="lbl">Public / reachable</p><p class="val high">%d</p></div>`, r.Rollups.PublicReachable)
	w(`<div class="card"><p class="lbl">Holding prod creds</p><p class="val crit">%d</p></div>`, r.Rollups.ProdCredentialed)
	w(`</div>`)

	// 2. Map — inventory
	w(`<h2><span class="n">2.</span> Map — the inventory</h2>`)
	if len(r.Apps) == 0 {
		w(`<p class="empty">No apps discovered in the slices scanned.</p>`)
	} else {
		w(`<table><thead><tr><th>App</th><th>Source</th><th>Location</th><th>Auth</th><th>Risk</th><th>Remediation</th></tr></thead><tbody>`)
		for _, a := range r.Apps {
			loc := a.URL
			if loc == "" {
				loc = a.Host + a.Path
			}
			w(`<tr><td><strong>%s</strong></td><td>%s</td><td class="mono">%s</td><td>%s</td><td><span class="pill %s">%s %d</span></td><td>%s</td></tr>`,
				esc(displayName(a)), esc(a.Source), esc(loc), esc(a.AuthPosture),
				tierClass(a.RiskTier), esc(a.RiskTier), a.RiskScore, esc(remediation(a)))
		}
		w(`</tbody></table>`)
	}

	// 3. Sanctioned path
	w(`<h2><span class="n">3.</span> Establish a sanctioned path</h2>`)
	if len(r.Sanctioned) == 0 {
		w(`<p class="lead">No sanctioned-path registry defined yet. Define approved platforms, acceptable data categories, and a minimum authentication standard so builders have a safe, fast way to ship.</p>`)
	} else {
		w(`<table><thead><tr><th>Platform</th><th>Acceptable data</th><th>Minimum auth</th></tr></thead><tbody>`)
		for _, s := range r.Sanctioned {
			w(`<tr><td><strong>%s</strong></td><td>%s</td><td>%s</td></tr>`,
				esc(s.Platform), esc(strings.Join(s.DataCategories, ", ")), esc(s.MinAuthStandard))
		}
		w(`</tbody></table>`)
	}

	// 4. Continuous + coverage
	w(`<h2><span class="n">4.</span> Make it continuous</h2>`)
	w(`<p class="lead">Coverage is never &ldquo;done&rdquo; — this reflects current state, not a one-time snapshot. Recurring scans diff against prior state and alert on high/critical drift (a login-walled app going default-admin, a new production credential appearing).</p>`)
	w(`<div class="cov"><strong>Coverage caveat.</strong> This audit covers the slices below; anything outside them relies on builder self-report via intake.<ul>`)
	w(`<li><strong>Perimeter / published-to-web:</strong> %s</li>`, covHTML(r.Coverage.ExternalScanned))
	w(`<li><strong>Managed endpoints (agent):</strong> %s</li>`, covHTML(r.Coverage.EndpointScanned))
	w(`<li><strong>BYOD / contractor / personal devices:</strong> %s</li>`, intakeHTML(r.Coverage.IntakeOpen))
	w(`</ul></div>`)

	w(`<footer>Zero Day Security · szdsecurity.com · This report contains a point-in-time inventory and is confidential to %s.</footer>`, esc(r.TenantName))
	w(`</div></body></html>`)
	return b.String()
}

func tierClass(tier string) string {
	switch tier {
	case shadowbuilder.RiskCritical:
		return "crit"
	case shadowbuilder.RiskHigh:
		return "high"
	case shadowbuilder.RiskMedium:
		return "med"
	case shadowbuilder.RiskLow:
		return "low"
	}
	return "info"
}

func covHTML(scanned bool) string {
	if scanned {
		return `<span class="ok">scanned ✓</span>`
	}
	return `<span class="high">not scanned — relies on intake</span>`
}

func intakeHTML(open bool) string {
	if open {
		return `covered by self-service intake (portal live)`
	}
	return `<span class="high">no intake portal yet — blind spot</span>`
}
