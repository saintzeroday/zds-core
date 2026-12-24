package web

import (
	"fmt"
	"html/template"
	"io"
	"net/http"

	"github.com/saintzeroday/zds-core/internal/textutil"
	"github.com/saintzeroday/zds-core/model"
)

// pageTemplates holds per-page templates (layout + page content).
var pageTemplates map[string]*template.Template

func init() {
	pageTemplates = make(map[string]*template.Template)

	funcMap := template.FuncMap{
		// hasModule reports whether a product is enabled for the current (default)
		// tenant — drives which nav items show. Core products are always true.
		// These four are parse-time placeholders; Server.render rebinds them per
		// request to the operator's selected tenant (see tenantTemplate).
		"hasModule":       hasModule,
		"tenantList":      func() []model.Tenant { return nil },
		"currentTenantID": func() int64 { return 1 },
		"csrf":            func() string { return "" },
		"truncate":        textutil.Truncate,
		"mulf":            func(a, b float64) float64 { return a * b },
		"divf": func(a, b float64) float64 {
			if b == 0 {
				return 0
			}
			return a / b
		},
		"itof":     func(i int) float64 { return float64(i) },
		"multiply": func(a int, b float64) float64 { return float64(a) * b },
		"percent": func(part, total int) int {
			if total == 0 {
				return 0
			}
			return (part * 100) / total
		},
		"add": func(a, b int) int { return a + b },
		"inGroup": func(nav, group string) bool {
			switch group {
			case "fleet":
				switch nav {
				case "assets", "network_map", "easm", "patches", "edr", "edr_agents", "edr_alerts", "sentinel_swarm", "edr_shield", "edr_fim":
					return true
				}
			case "identity":
				switch nav {
				case "itdr", "aisec", "shadow_ai", "shadow_builders", "scuba", "ad_results":
					return true
				}
			case "intel":
				switch nav {
				case "threatintel", "global_intel", "diamond", "attackpath", "redteam":
					return true
				}
			case "response":
				switch nav {
				case "incidents", "workflows", "cirp", "tabletop", "remote":
					return true
				}
			case "system":
				switch nav {
				case "scans", "actions", "reports", "audit", "integrations", "caldera", "malcolm", "tenants", "settings":
					return true
				}
			}
			return false
		},
	}

	pages := []string{
		"dashboard.html",
		"caldera.html",
		"malcolm.html",
		"assets.html",
		"network_map.html",
		"findings.html",
		"scans.html",
		"ad_results.html",
		"reports.html",
		"edr.html",
		"edr_agents.html",
		"edr_alerts.html",
		"edr_fim.html",
		"edr_shield.html",
		"sentinel_swarm.html",
		"patches.html",
		"actions.html",
		"remote.html",
		"remote_terminal.html",
		"remote_desktop.html",
		"incidents.html",
		"workflows.html",
		"audit.html",
		"attackpath.html",
		"threatintel.html",
		"global_intel.html",
		"integrations.html",
		"easm.html",
		"intelligence.html",
		"itdr.html",
		"cirp.html",
		"tabletop.html",
		"diamond.html",
		"shadow_ai.html",
		"shadow_builders.html",
		"aisec.html",
		"scuba.html",
		"redteam.html",
		"settings.html",
		"tenants.html",
	}

	for _, page := range pages {
		t := template.Must(
			template.New("").Funcs(funcMap).ParseFS(templateFS, "templates/layout.html", "templates/"+page),
		)
		pageTemplates[page] = t
	}
}

// tenantTemplate clones a page template and binds hasModule to the operator's
// currently-selected tenant, so the nav and route gating reflect THAT customer's
// enabled products (not a global default). Clone+Funcs is per-render; dashboard
// pages are not a hot path.
func (s *Server) tenantTemplate(r *http.Request, page string) (*template.Template, error) {
	t, ok := pageTemplates[page]
	if !ok {
		return nil, fmt.Errorf("no template %q", page)
	}
	tid := s.currentTenant(r)
	ct, err := t.Clone()
	if err != nil {
		return nil, err
	}
	ct.Funcs(template.FuncMap{
		"hasModule":       func(key string) bool { return hasModuleForTenant(tid, key) },
		"currentTenantID": func() int64 { return tid },
		"csrf":            func() string { return s.CSRFToken(r) },
		"tenantList": func() []model.Tenant {
			ts, err := s.db.ListTenants()
			if err != nil {
				return nil
			}
			return ts
		},
	})
	return ct, nil
}

// render executes the layout template for the given page with the provided data,
// scoped to the request's selected tenant.
func (s *Server) render(w io.Writer, r *http.Request, page string, data interface{}) error {
	ct, err := s.tenantTemplate(r, page)
	if err != nil {
		return err
	}
	return ct.ExecuteTemplate(w, "layout.html", data)
}

// renderPartial executes only a named template block (for HTMX partial responses),
// scoped to the request's selected tenant.
func (s *Server) renderPartial(w io.Writer, r *http.Request, page, name string, data interface{}) error {
	ct, err := s.tenantTemplate(r, page)
	if err != nil {
		return err
	}
	return ct.ExecuteTemplate(w, name, data)
}
