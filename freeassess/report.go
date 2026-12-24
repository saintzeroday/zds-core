package freeassess

import (
	"bytes"
	"fmt"
	"html/template"
	"strconv"
	"strings"

	"github.com/go-pdf/fpdf"
)

// RenderHTML produces a standalone, email-client-safe HTML report. All CSS is
// inline or in a single <style> block, there are no external resources, and the
// layout uses tables so it survives Outlook/Gmail rendering. unsubscribeURL is
// embedded in the footer; pass "" to omit it (e.g. for a preview).
func RenderHTML(r *Result, unsubscribeURL string) ([]byte, error) {
	var buf bytes.Buffer
	if err := reportTmpl.Execute(&buf, newReportView(r, unsubscribeURL)); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// reportView is the flattened, presentation-ready shape passed to the template.
type reportView struct {
	Domain         string
	Score          int
	Grade          string
	GradeColor     string
	ScoreBlurb     string
	TopFindings    []findingView
	ShodanHosts    []HostExposure
	ShodanSummary  string
	AllFindings    []findingView
	Limitations    []string
	UnsubscribeURL string
	Generated      string
	HasShodan      bool
}

type findingView struct {
	Title       string
	Severity    string
	SeverityCap string
	Color       string
	Description string
	Fix         string
	Evidence    string
}

func newReportView(r *Result, unsub string) reportView {
	v := reportView{
		Domain:         r.Domain,
		Score:          r.PostureScore,
		Grade:          r.PostureGrade,
		GradeColor:     gradeColor(r.PostureGrade),
		ScoreBlurb:     scoreBlurb(r.PostureScore),
		Limitations:    r.Limitations,
		UnsubscribeURL: unsub,
		Generated:      r.FinishedAt.Format("January 2, 2006"),
	}
	for _, f := range r.Findings {
		fv := findingView{
			Title:       f.Title,
			Severity:    f.Severity,
			SeverityCap: strings.ToUpper(f.Severity),
			Color:       severityHex(f.Severity),
			Description: f.Description,
			Fix:         f.Fix,
			Evidence:    f.Evidence,
		}
		v.AllFindings = append(v.AllFindings, fv)
	}
	if len(v.AllFindings) > 3 {
		v.TopFindings = v.AllFindings[:3]
	} else {
		v.TopFindings = v.AllFindings
	}
	if r.Shodan != nil && len(r.Shodan.Hosts) > 0 {
		v.HasShodan = true
		v.ShodanHosts = r.Shodan.Hosts
		v.ShodanSummary = fmt.Sprintf("%d exposed host(s), %d open port(s), and %d known vulnerabilit(y/ies) are visible from the public internet right now.",
			len(r.Shodan.Hosts), r.Shodan.TotalOpen, r.Shodan.TotalVulns)
	}
	return v
}

func gradeColor(grade string) string {
	switch grade {
	case "A":
		return "#1a7f37"
	case "B":
		return "#2da44e"
	case "C":
		return "#bf8700"
	case "D":
		return "#cf5500"
	default:
		return "#cf222e"
	}
}

func severityHex(sev string) string {
	switch sev {
	case SeverityCritical:
		return "#cf222e"
	case SeverityHigh:
		return "#cf5500"
	case SeverityMedium:
		return "#bf8700"
	case SeverityLow:
		return "#0969da"
	default:
		return "#57606a"
	}
}

func scoreBlurb(score int) string {
	switch {
	case score >= 90:
		return "Strong. A few small items to tighten, but your public exposure looks well managed."
	case score >= 75:
		return "Good, with some gaps worth closing soon."
	case score >= 60:
		return "Fair. There are real weaknesses an attacker could notice — worth acting on."
	case score >= 40:
		return "Weak. Several issues are visible from the public internet and should be fixed promptly."
	default:
		return "At risk. Significant exposure is visible publicly and needs urgent attention."
	}
}

// reportTmpl is the email-safe HTML report. Inline styles + a single style
// block; table-based layout; no external assets. html/template auto-escapes.
var reportTmpl = template.Must(template.New("report").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>External Security Snapshot for {{.Domain}}</title>
<style>
  body{margin:0;padding:0;background:#f4f6f9;font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;color:#1f2328}
  .wrap{max-width:680px;margin:0 auto;padding:16px}
  .card{background:#ffffff;border:1px solid #e2e6eb;border-radius:10px;padding:24px;margin-bottom:16px}
  h1{font-size:22px;margin:0 0 4px}
  h2{font-size:17px;margin:0 0 12px;padding-bottom:8px;border-bottom:2px solid #eef1f4}
  p{line-height:1.55;margin:0 0 12px}
  .muted{color:#57606a;font-size:13px}
  .score{font-size:44px;font-weight:700;line-height:1}
  .badge{display:inline-block;padding:2px 8px;border-radius:4px;color:#fff;font-size:11px;font-weight:700;letter-spacing:.3px}
  table{width:100%;border-collapse:collapse;font-size:13px}
  th,td{text-align:left;padding:8px 10px;border-bottom:1px solid #eef1f4;vertical-align:top}
  th{background:#f6f8fa;font-size:12px;text-transform:uppercase;letter-spacing:.3px;color:#57606a}
  .fix{background:#f0f7ff;border-left:3px solid #0969da;padding:10px 12px;border-radius:0 6px 6px 0;margin-top:8px}
  .alarm{background:#fff5f5;border:1px solid #ffd7d7;border-radius:8px;padding:14px;margin-bottom:10px}
  .footer{text-align:center;color:#8b949e;font-size:12px;padding:8px 0 24px}
</style></head>
<body>
<div class="wrap">

  <div class="card">
    <h1>External Security Snapshot</h1>
    <p class="muted">Public-data-only assessment for <strong>{{.Domain}}</strong> &middot; {{.Generated}}</p>
    <table role="presentation"><tr>
      <td style="width:120px">
        <div class="score" style="color:{{.GradeColor}}">{{.Score}}<span style="font-size:18px;color:#8b949e">/100</span></div>
        <span class="badge" style="background:{{.GradeColor}}">GRADE {{.Grade}}</span>
      </td>
      <td><p style="margin:0">{{.ScoreBlurb}}</p>
        <p class="muted" style="margin:8px 0 0">This "posture score" is our plain-English rating of how your organization looks to an outsider using only public information — higher is better.</p>
      </td>
    </tr></table>
  </div>

  {{if .TopFindings}}
  <div class="card">
    <h2>Your top {{len .TopFindings}} things to fix first</h2>
    {{range .TopFindings}}
      <div style="margin-bottom:18px">
        <span class="badge" style="background:{{.Color}}">{{.SeverityCap}}</span>
        <strong style="margin-left:6px">{{.Title}}</strong>
        <p style="margin:8px 0 0">{{.Description}}</p>
        <div class="fix"><strong>How to fix it:</strong> {{.Fix}}</div>
        {{if .Evidence}}<p class="muted" style="margin:8px 0 0">Evidence: {{.Evidence}}</p>{{end}}
      </div>
    {{end}}
  </div>
  {{end}}

  {{if .HasShodan}}
  <div class="card">
    <h2>What is exposed to the internet right now</h2>
    <p>Public internet-scanning services (like Shodan) continuously catalog every device reachable online. Here is what they can already see about {{.Domain}} — no one had to break in to find this.</p>
    <p><strong>{{.ShodanSummary}}</strong></p>
    {{range .ShodanHosts}}
      <div class="alarm">
        <strong>{{if .Hostnames}}{{index .Hostnames 0}} {{end}}({{.IP}})</strong>{{if .Org}} &middot; <span class="muted">{{.Org}}</span>{{end}}
        <table role="presentation" style="margin-top:8px">
          <tr><th style="width:80px">Open port</th><th>Service (what it is)</th></tr>
          {{range .Services}}<tr><td>{{.Port}}</td><td>{{.Product}}{{if .Version}} {{.Version}}{{end}}</td></tr>{{end}}
          {{if not .Services}}<tr><td colspan="2" class="muted">Open ports: {{range $i,$p := .OpenPorts}}{{if $i}}, {{end}}{{$p}}{{end}}</td></tr>{{end}}
        </table>
        {{if .Vulns}}<p class="muted" style="margin:8px 0 0">Possible known vulnerabilities (based on software versions, not confirmed): {{range $i,$v := .Vulns}}{{if $i}}, {{end}}{{$v}}{{end}}</p>{{end}}
      </div>
    {{end}}
    <p class="muted">A "port" is a numbered door into a computer; an "open port" means that door answers strangers on the internet. Doors that don't need to face the public (databases, remote-desktop, file sharing) are the ones attackers look for first.</p>
  </div>
  {{end}}

  {{if .AllFindings}}
  <div class="card">
    <h2>Full list of findings</h2>
    <table role="presentation">
      <tr><th style="width:80px">Severity</th><th>Finding</th></tr>
      {{range .AllFindings}}
        <tr><td><span class="badge" style="background:{{.Color}}">{{.SeverityCap}}</span></td><td>{{.Title}}</td></tr>
      {{end}}
    </table>
  </div>
  {{end}}

  <div class="card">
    <h2>What this free assessment can NOT see</h2>
    <p class="muted">Being honest about the limits matters. This snapshot is built only from public data — we never touched your systems.</p>
    <ul class="muted" style="line-height:1.6;padding-left:18px">
      {{range .Limitations}}<li>{{.}}</li>{{end}}
    </ul>
  </div>

  <div class="footer">
    This report was generated from publicly available data only. We did not connect to or scan your systems.<br>
    {{if .UnsubscribeURL}}<a href="{{.UnsubscribeURL}}" style="color:#8b949e">Unsubscribe</a>{{end}}
  </div>

</div>
</body></html>`))

// ---- PDF ----

// RenderPDF produces a PDF version of the report using the same structure.
func RenderPDF(r *Result) ([]byte, error) {
	pdf := fpdf.New("P", "mm", "A4", "")
	pdf.SetMargins(18, 18, 18)
	pdf.SetAutoPageBreak(true, 18)
	pdf.AddPage()

	// Header.
	pdf.SetFont("Helvetica", "B", 20)
	pdf.Cell(0, 10, "External Security Snapshot")
	pdf.Ln(9)
	pdf.SetFont("Helvetica", "", 10)
	pdf.SetTextColor(90, 96, 106)
	pdf.Cell(0, 6, fmt.Sprintf("Public-data-only assessment for %s  -  %s", r.Domain, r.FinishedAt.Format("January 2, 2006")))
	pdf.Ln(12)

	// Score.
	pdf.SetTextColor(0, 0, 0)
	pdf.SetFont("Helvetica", "B", 30)
	rc, gc, bc := gradeRGB(r.PostureGrade)
	pdf.SetTextColor(rc, gc, bc)
	pdf.Cell(0, 12, fmt.Sprintf("%d/100   Grade %s", r.PostureScore, r.PostureGrade))
	pdf.Ln(11)
	pdf.SetTextColor(40, 40, 40)
	pdf.SetFont("Helvetica", "", 10)
	pdfMultiCell(pdf, scoreBlurb(r.PostureScore))
	pdf.Ln(4)

	// Top findings.
	top := r.Findings
	if len(top) > 3 {
		top = top[:3]
	}
	if len(top) > 0 {
		pdfSection(pdf, "Your top things to fix first")
		for _, f := range top {
			pdf.SetFont("Helvetica", "B", 11)
			pdf.SetTextColor(0, 0, 0)
			pdfMultiCell(pdf, fmt.Sprintf("[%s] %s", strings.ToUpper(f.Severity), f.Title))
			pdf.SetFont("Helvetica", "", 10)
			pdf.SetTextColor(40, 40, 40)
			pdfMultiCell(pdf, f.Description)
			pdf.SetTextColor(9, 105, 218)
			pdfMultiCell(pdf, "How to fix it: "+f.Fix)
			pdf.SetTextColor(40, 40, 40)
			pdf.Ln(3)
		}
	}

	// Shodan.
	if r.Shodan != nil && len(r.Shodan.Hosts) > 0 {
		pdfSection(pdf, "What is exposed to the internet right now")
		pdf.SetFont("Helvetica", "", 10)
		pdfMultiCell(pdf, fmt.Sprintf("%d exposed host(s), %d open port(s), and %d known vulnerabilities are visible from the public internet.",
			len(r.Shodan.Hosts), r.Shodan.TotalOpen, r.Shodan.TotalVulns))
		pdf.Ln(1)
		for _, h := range r.Shodan.Hosts {
			label := h.IP
			if len(h.Hostnames) > 0 {
				label = h.Hostnames[0] + " (" + h.IP + ")"
			}
			pdf.SetFont("Helvetica", "B", 10)
			pdfMultiCell(pdf, label)
			pdf.SetFont("Helvetica", "", 9)
			ports := make([]string, 0, len(h.OpenPorts))
			for _, p := range h.OpenPorts {
				ports = append(ports, strconv.Itoa(p))
			}
			pdfMultiCell(pdf, "Open ports: "+strings.Join(ports, ", "))
			if len(h.Vulns) > 0 {
				pdfMultiCell(pdf, "Possible known vulnerabilities: "+strings.Join(h.Vulns, ", "))
			}
			pdf.Ln(2)
		}
	}

	// Full findings.
	if len(r.Findings) > 0 {
		pdfSection(pdf, "Full list of findings")
		pdf.SetFont("Helvetica", "", 9)
		for _, f := range r.Findings {
			pdfMultiCell(pdf, fmt.Sprintf("- [%s] %s", strings.ToUpper(f.Severity), f.Title))
		}
		pdf.Ln(2)
	}

	// Limitations.
	pdfSection(pdf, "What this free assessment can NOT see")
	pdf.SetFont("Helvetica", "", 9)
	pdf.SetTextColor(90, 96, 106)
	for _, l := range r.Limitations {
		pdfMultiCell(pdf, "- "+l)
	}

	var buf bytes.Buffer
	if err := pdf.Output(&buf); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func pdfSection(pdf *fpdf.Fpdf, title string) {
	pdf.Ln(4)
	pdf.SetFont("Helvetica", "B", 13)
	pdf.SetTextColor(0, 0, 0)
	pdf.Cell(0, 8, title)
	pdf.Ln(9)
}

func pdfMultiCell(pdf *fpdf.Fpdf, s string) {
	pdf.MultiCell(0, 5, s, "", "L", false)
}

func gradeRGB(grade string) (int, int, int) {
	switch grade {
	case "A":
		return 26, 127, 55
	case "B":
		return 45, 164, 78
	case "C":
		return 191, 135, 0
	case "D":
		return 207, 85, 0
	default:
		return 207, 34, 46
	}
}
