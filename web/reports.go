package web

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"strconv"
	"strings"
	"time"

	xport "github.com/saintzeroday/zds-core/export"
	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/report"
	"github.com/saintzeroday/zds-core/store"
)

func (s *Server) listAllTenantAssets(tid int64) []model.Asset {
	var out []model.Asset
	for _, ctxName := range []string{"internal", "external"} {
		if rows, err := s.db.ListAssets(ctxName, tid); err == nil {
			out = append(out, rows...)
		}
	}
	return out
}

func csvSafeCell(v string) string {
	if v == "" {
		return v
	}
	switch v[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + v
	}
	return v
}

func (s *Server) handleDownloadCSV(w http.ResponseWriter, r *http.Request) {
	tid := s.currentTenant(r)
	severity := strings.TrimSpace(r.URL.Query().Get("severity"))

	rows, err := s.db.ListFindingsFiltered(tid, "", severity, "", "")
	if err != nil {
		http.Error(w, "failed to list findings", http.StatusInternalServerError)
		return
	}

	filename := fmt.Sprintf("zds-findings-%s.csv", time.Now().Format("2006-01-02"))
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))

	cw := csv.NewWriter(w)
	_ = cw.Write([]string{
		"Severity", "Title", "Asset IP", "Hostname", "CVE", "CVSS", "In KEV",
		"Port", "Service", "State", "Discovered",
	})
	for _, row := range rows {
		f := row.Finding
		portStr := ""
		if f.Port > 0 {
			portStr = strconv.Itoa(f.Port)
		}
		cvssStr := ""
		if f.CVSSBaseScore > 0 {
			cvssStr = fmt.Sprintf("%.1f", f.CVSSBaseScore)
		}
		kevStr := "no"
		if f.InKEV {
			kevStr = "yes"
		}
		_ = cw.Write([]string{
			csvSafeCell(f.Severity),
			csvSafeCell(f.Title),
			csvSafeCell(row.AssetIP),
			csvSafeCell(row.AssetHostname),
			csvSafeCell(f.CVEID),
			cvssStr,
			kevStr,
			portStr,
			csvSafeCell(f.Service),
			csvSafeCell(f.State),
			f.DiscoveredAt.Format("2006-01-02"),
		})
	}
	cw.Flush()
}

func (s *Server) handleDownloadJSON(w http.ResponseWriter, r *http.Request) {
	tid := s.currentTenant(r)

	tenantName := "Default"
	if t, err := s.db.GetTenant(tid); err == nil && t != nil {
		tenantName = t.Name
	}
	counts, err := s.db.CountFindingsBySeverity(tid)
	if err != nil || counts == nil {
		counts = &store.SeverityCounts{}
	}
	compliance, err := s.db.GetComplianceStats(tid)
	if err != nil || compliance == nil {
		compliance = &store.ComplianceStats{}
	}
	breaches, _ := s.db.ListSLABreaches(tid)
	assets, _ := s.db.ListAssetSummaries(tid, "")
	findings, _ := s.db.ListFindingsFiltered(tid, "", "", "", "")

	payload := map[string]interface{}{
		"generated_at":    time.Now().UTC().Format(time.RFC3339),
		"tenant":          tenantName,
		"risk_score":      report.ComputeRiskScore(counts, compliance),
		"severity_counts": counts,
		"compliance":      compliance,
		"sla_breaches":    breaches,
		"assets":          assets,
		"findings":        findings,
	}

	filename := fmt.Sprintf("zds-assessment-%s.json", time.Now().Format("2006-01-02"))
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(payload)
}

func (s *Server) handleDownloadOSCAL(w http.ResponseWriter, r *http.Request) {
	tid := s.currentTenant(r)
	framework := strings.TrimSpace(r.URL.Query().Get("framework"))
	if framework != "cmmc-l2" {
		framework = "nist-171"
	}
	docType := strings.TrimSpace(r.URL.Query().Get("type"))
	switch docType {
	case "ssp", "ar", "poam":
	default:
		docType = "all"
	}

	tenantName := "ZDS Managed Environment"
	if t, err := s.db.GetTenant(tid); err == nil && t != nil && t.Name != "" {
		tenantName = t.Name
	}
	stats, err := s.db.GetComplianceStats(tid)
	if err != nil || stats == nil {
		stats = &store.ComplianceStats{}
	}
	assets := s.listAllTenantAssets(tid)
	findings, _ := s.db.ListFindingsByTenant(tid)
	cveIDs, _ := s.db.ListFindingCVEIDs()
	vulns, _ := s.db.ListVulnerabilitiesByCVEIDs(cveIDs)

	controls := []xport.ComplianceControl{
		{
			ControlID:    "3.11.2",
			CMMCPractice: "RA.L2-3.11.2",
			Title:        "Periodically scan for vulnerabilities in organizational systems",
			Status:       oscalStatus(len(assets) > 0),
			Details:      fmt.Sprintf("%d managed assets inventoried", len(assets)),
		},
		{
			ControlID:    "3.11.3",
			CMMCPractice: "RA.L2-3.11.3",
			Title:        "Remediate vulnerabilities in accordance with risk assessments",
			Status:       oscalStatus(stats.KEVOpenFindings == 0 && stats.OpenCritical == 0),
			Details:      fmt.Sprintf("%d open critical findings, %d KEV open", stats.OpenCritical, stats.KEVOpenFindings),
		},
		{
			ControlID:    "3.4.1",
			CMMCPractice: "CM.L2-3.4.1",
			Title:        "Establish and maintain baseline configurations and inventories",
			Status:       oscalStatus(stats.EOLSoftware == 0),
			Details:      fmt.Sprintf("%d software packages tracked, %d EOL", stats.TotalSoftware, stats.EOLSoftware),
		},
	}

	doc := xport.GenerateOSCAL(xport.OSCALInput{
		Framework:  framework,
		SystemName: tenantName,
		TenantID:   tid,
		Assets:     assets,
		Findings:   findings,
		Vulns:      vulns,
		Controls:   controls,
		DocType:    docType,
	})

	filename := fmt.Sprintf("zds-oscal-%s-%s-%s.json", framework, docType, time.Now().Format("2006-01-02"))
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(doc)
}

func oscalStatus(ok bool) string {
	if ok {
		return "pass"
	}
	return "fail"
}

func (s *Server) handleDownloadSBOM(w http.ResponseWriter, r *http.Request) {
	tid := s.currentTenant(r)
	software, _ := s.db.ListSoftwareByTenant(tid)
	summaries, _ := s.db.ListAssetSummaries(tid, "")
	assetMap := make(map[int64]xport.AssetInfo, len(summaries))
	for _, a := range summaries {
		assetMap[a.AssetID] = xport.AssetInfo{
			ID:        a.AssetID,
			IPAddress: a.IPAddress,
			Hostname:  a.Hostname,
			Context:   a.Context,
		}
	}

	bom := xport.GenerateSBOM(software, assetMap)
	filename := fmt.Sprintf("zds-sbom-cyclonedx-%s.json", time.Now().Format("2006-01-02"))
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(bom)
}

func (s *Server) handleDownloadCSAF(w http.ResponseWriter, r *http.Request) {
	tid := s.currentTenant(r)
	rows, _ := s.db.ListFindingsFiltered(tid, "", "", "", "")
	summaries, _ := s.db.ListAssetSummaries(tid, "")
	cveIDs, _ := s.db.ListFindingCVEIDs()
	vulns, _ := s.db.ListVulnerabilitiesByCVEIDs(cveIDs)

	assetMap := make(map[int64]xport.AssetInfo, len(summaries))
	for _, a := range summaries {
		assetMap[a.AssetID] = xport.AssetInfo{
			ID:        a.AssetID,
			IPAddress: a.IPAddress,
			Hostname:  a.Hostname,
			Context:   a.Context,
		}
	}
	fwa := make([]xport.FindingWithAsset, 0, len(rows))
	for _, row := range rows {
		fwa = append(fwa, xport.FindingWithAsset{
			Finding: row.Finding,
			AssetIP: row.AssetIP,
		})
	}

	doc := xport.GenerateCSAF(vulns, fwa, assetMap)
	filename := fmt.Sprintf("zds-csaf-vex-%s.json", time.Now().Format("2006-01-02"))
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(doc)
}

var executiveHTMLReportTmpl = template.Must(template.New("exec_html").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>ZDS Core Security Assessment — {{.TenantName}}</title>
<style>
*{box-sizing:border-box}
body{margin:0;padding:40px 24px;background:#07090e;color:#f5f5f7;font-family:-apple-system,BlinkMacSystemFont,"SF Pro Display",Inter,system-ui,sans-serif;line-height:1.5}
.wrap{max-width:980px;margin:0 auto}
.head{display:flex;justify-content:space-between;align-items:flex-end;border-bottom:1px solid rgba(255,255,255,0.12);padding-bottom:20px;margin-bottom:28px}
h1{margin:0;font-size:28px;letter-spacing:-0.02em}
.sub{color:#949ba8;font-size:13px;margin-top:4px}
.kpis{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin-bottom:28px}
.kpi{background:#11141c;border:1px solid rgba(255,255,255,0.1);border-radius:16px;padding:18px;text-align:center}
.kpi .val{font-size:32px;font-weight:700;font-variant-numeric:tabular-nums}
.kpi .lbl{font-size:11px;text-transform:uppercase;letter-spacing:0.1em;color:#949ba8;margin-top:4px}
h2{font-size:15px;text-transform:uppercase;letter-spacing:0.12em;color:#949ba8;margin:28px 0 12px}
table{width:100%;border-collapse:collapse;background:#11141c;border:1px solid rgba(255,255,255,0.1);border-radius:14px;overflow:hidden;font-size:13px}
th,td{padding:10px 14px;text-align:left;border-bottom:1px solid rgba(255,255,255,0.06)}
th{font-size:11px;text-transform:uppercase;letter-spacing:0.08em;color:#949ba8;background:rgba(255,255,255,0.03)}
.pill{display:inline-block;padding:2px 9px;border-radius:9999px;font-size:11px;font-weight:600;text-transform:uppercase}
.critical{background:rgba(230,25,46,0.18);color:#ff6b78}
.high{background:rgba(251,146,60,0.18);color:#fdba74}
.medium{background:rgba(251,191,36,0.16);color:#fde047}
.low{background:rgba(74,222,128,0.14);color:#86efac}
.mono{font-family:ui-monospace,"SF Mono",monospace;font-size:12px}
@media print{body{background:#fff;color:#111}.kpi,table{background:#fff;border-color:#ddd}th{background:#f5f5f5;color:#333}.sub,.kpi .lbl,h2{color:#555}}
</style>
</head>
<body>
<div class="wrap">
  <div class="head">
    <div>
      <h1>ZDS Core Executive Security Report</h1>
      <div class="sub">Environment: {{.TenantName}} &middot; Generated {{.GeneratedAt}}</div>
    </div>
    <div class="mono sub">Zero Day Security</div>
  </div>
  <div class="kpis">
    <div class="kpi"><div class="val">{{.RiskScore}}/100</div><div class="lbl">Risk Score</div></div>
    <div class="kpi"><div class="val">{{.TotalAssets}}</div><div class="lbl">Assets</div></div>
    <div class="kpi"><div class="val">{{.Counts.Critical}}</div><div class="lbl">Critical</div></div>
    <div class="kpi"><div class="val">{{.SLABreaches}}</div><div class="lbl">SLA Breaches</div></div>
  </div>
  <h2>Open Findings ({{len .Findings}})</h2>
  <table>
    <thead><tr><th>Severity</th><th>Title</th><th>Host</th><th>CVE</th><th>State</th></tr></thead>
    <tbody>
    {{range .Findings}}
      <tr>
        <td><span class="pill {{.Finding.Severity}}">{{.Finding.Severity}}</span></td>
        <td>{{.Finding.Title}}</td>
        <td class="mono">{{.AssetIP}}</td>
        <td class="mono">{{if .Finding.CVEID}}{{.Finding.CVEID}}{{else}}—{{end}}</td>
        <td>{{.Finding.State}}</td>
      </tr>
    {{else}}
      <tr><td colspan="5">No open findings recorded.</td></tr>
    {{end}}
    </tbody>
  </table>
</div>
</body>
</html>`))

func (s *Server) handleDownloadHTML(w http.ResponseWriter, r *http.Request) {
	tid := s.currentTenant(r)
	tenantName := "Default"
	if t, err := s.db.GetTenant(tid); err == nil && t != nil {
		tenantName = t.Name
	}
	counts, err := s.db.CountFindingsBySeverity(tid)
	if err != nil || counts == nil {
		counts = &store.SeverityCounts{}
	}
	compliance, err := s.db.GetComplianceStats(tid)
	if err != nil || compliance == nil {
		compliance = &store.ComplianceStats{}
	}
	intCount, extCount, _ := s.db.CountAssetsByContext(tid)
	breaches, _ := s.db.ListSLABreaches(tid)
	findings, _ := s.db.ListFindingsFiltered(tid, "", "", "", "")

	filename := fmt.Sprintf("zds-executive-report-%s.html", time.Now().Format("2006-01-02"))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
	_ = executiveHTMLReportTmpl.Execute(w, map[string]interface{}{
		"TenantName":  tenantName,
		"GeneratedAt": time.Now().Format("2006-01-02 15:04 UTC"),
		"RiskScore":   report.ComputeRiskScore(counts, compliance),
		"TotalAssets": intCount + extCount,
		"Counts":      counts,
		"SLABreaches": len(breaches),
		"Findings":    findings,
	})
}
