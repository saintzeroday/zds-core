// Package module is the single source of truth for ZDS Core's product catalog —
// the dashboard capabilities that can be enabled or disabled per customer.
//
// A Product maps 1:1 to a dashboard nav item (Key matches the page's {{.Nav}} value
// and the route handler). Core products are the always-on platform shell (you can't
// operate the dashboard without them) and are never toggleable. Everything else is
// an opt-in add-on: off by default for a new tenant, switched on per sale. The
// store records per-tenant enable state (store/modules.go); the web layer hides
// disabled add-ons in the nav and gates their routes.
package module

// Product is one catalog entry. Key is the stable identifier (== the nav key and
// the route handler's module). Core products are always on and not user-toggleable.
type Product struct {
	Key   string // stable id, matches the page's .Nav value
	Name  string // display name in the Products settings UI
	Icon  string // lucide icon name (for the UI)
	Path  string // primary dashboard path
	Core  bool   // always-on platform shell; not toggleable
	Group string // settings UI grouping
}

// catalog is the full product list. Core = the platform shell; the rest are
// opt-in security add-ons sold per customer.
var catalog = []Product{
	// Core platform (always on)
	{Key: "dashboard", Name: "Dashboard", Icon: "layout-dashboard", Path: "/", Core: true, Group: "Platform"},
	{Key: "findings", Name: "Findings", Icon: "shield-alert", Path: "/findings", Core: true, Group: "Platform"},
	{Key: "assets", Name: "Inventory", Icon: "server", Path: "/assets", Core: true, Group: "Platform"},
	{Key: "scans", Name: "Scans", Icon: "scan-line", Path: "/scans", Core: true, Group: "Platform"},
	{Key: "actions", Name: "Actions", Icon: "zap", Path: "/actions", Core: true, Group: "Platform"},
	{Key: "reports", Name: "Reports", Icon: "file-text", Path: "/reports", Core: true, Group: "Platform"},
	{Key: "integrations", Name: "Integrations", Icon: "plug", Path: "/integrations", Core: true, Group: "Platform"},
	{Key: "caldera", Name: "CALDERA", Icon: "flame", Path: "/caldera", Core: true, Group: "Platform"},
	{Key: "malcolm", Name: "Malcolm", Icon: "network", Path: "/malcolm", Core: true, Group: "Platform"},
	{Key: "global_intel", Name: "Global Threat Map", Icon: "globe", Path: "/global-intel", Core: true, Group: "Platform"},
	{Key: "audit", Name: "Audit Log", Icon: "scroll-text", Path: "/audit", Core: true, Group: "Platform"},
	{Key: "settings", Name: "Settings", Icon: "settings", Path: "/settings", Core: true, Group: "Platform"},

	// Add-on products (opt-in)
	{Key: "edr", Name: "EDR", Icon: "monitor", Path: "/edr", Group: "Detection"},
	{Key: "edr_shield", Name: "EDR Shield", Icon: "shield", Path: "/edr/shield", Group: "Detection"},
	{Key: "itdr", Name: "Identity Threats (ITDR)", Icon: "fingerprint", Path: "/itdr", Group: "Detection"},
	{Key: "shadow_ai", Name: "Shadow AI", Icon: "bot", Path: "/shadow-ai", Group: "Detection"},
	{Key: "shadow_builders", Name: "Shadow Builders", Icon: "hammer", Path: "/shadow-builders", Group: "Detection"},
	{Key: "aisec", Name: "AI Security", Icon: "brain-circuit", Path: "/aisec", Group: "Detection"},
	{Key: "scuba", Name: "CISA SCuBA", Icon: "cloud-cog", Path: "/scuba", Group: "Compliance"},
	{Key: "ad_results", Name: "AD Assessment", Icon: "network", Path: "/ad-results", Group: "Detection"},
	{Key: "easm", Name: "Attack Surface (EASM)", Icon: "globe", Path: "/easm", Group: "Assets"},
	{Key: "patches", Name: "Patch Management", Icon: "package", Path: "/patches", Group: "Assets"},
	{Key: "threatintel", Name: "Threat Intel & IOCs", Icon: "radar", Path: "/threatintel", Group: "Threat Intel"},
	{Key: "diamond", Name: "Diamond Model", Icon: "diamond", Path: "/diamond", Group: "Threat Intel"},
	{Key: "redteam", Name: "Red Team", Icon: "crosshair", Path: "/redteam", Group: "Threat Intel"},
	{Key: "attackpath", Name: "Attack Paths", Icon: "route", Path: "/attackpath", Group: "Threat Intel"},
	{Key: "incidents", Name: "Incidents", Icon: "siren", Path: "/incidents", Group: "Response"},
	{Key: "workflows", Name: "Workflows", Icon: "workflow", Path: "/workflows", Group: "Response"},
	{Key: "cirp", Name: "CIRP", Icon: "file-warning", Path: "/cirp", Group: "Response"},
	{Key: "tabletop", Name: "Tabletop Exercises", Icon: "table", Path: "/tabletop", Group: "Response"},
	{Key: "remote", Name: "Remote Access (RMM)", Icon: "monitor-smartphone", Path: "/remote", Group: "Response"},
}

var byKey = func() map[string]Product {
	m := make(map[string]Product, len(catalog))
	for _, p := range catalog {
		m[p.Key] = p
	}
	return m
}()

// All returns the full catalog (core + add-ons), in display order.
func All() []Product { return catalog }

// AddOns returns the toggleable (non-core) products, in display order.
func AddOns() []Product {
	out := make([]Product, 0, len(catalog))
	for _, p := range catalog {
		if !p.Core {
			out = append(out, p)
		}
	}
	return out
}

// AddOnKeys returns the keys of the toggleable products.
func AddOnKeys() []string {
	out := make([]string, 0)
	for _, p := range catalog {
		if !p.Core {
			out = append(out, p.Key)
		}
	}
	return out
}

// IsCore reports whether key is a core (always-on) product. Unknown keys are
// treated as core (fail-open for nav items not yet in the catalog).
func IsCore(key string) bool {
	p, ok := byKey[key]
	if !ok {
		return true
	}
	return p.Core
}

// Known reports whether key is in the catalog.
func Known(key string) bool { _, ok := byKey[key]; return ok }

// ProductForPath returns the add-on product key that owns an HTTP path, by
// longest matching Path (so /edr/shield resolves to edr_shield, not edr), or ""
// if the path belongs to no add-on (a core page or a non-product route). Used to
// gate dashboard routes: a "" result is always allowed.
func ProductForPath(path string) string {
	best := ""
	bestLen := 0
	for _, p := range catalog {
		if p.Core || p.Path == "" || p.Path == "/" {
			continue
		}
		if path == p.Path || (len(path) > len(p.Path) && path[:len(p.Path)] == p.Path && path[len(p.Path)] == '/') {
			if len(p.Path) > bestLen {
				best, bestLen = p.Key, len(p.Path)
			}
		}
	}
	return best
}
