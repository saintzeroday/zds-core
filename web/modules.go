package web

import (
	"sync"

	"github.com/saintzeroday/zds-core/module"
	"github.com/saintzeroday/zds-core/store"
)

// Per-tenant product entitlements. Each tenant (customer) enables its own set of
// add-on products; core products are always on. The cache (tenant id -> enabled
// set) keeps the nav's hasModule check a cheap in-memory read. It is populated
// lazily on first access per tenant and refreshed after a toggle.
var (
	moduleDB    *store.DB // set by ReloadModules; used for lazy per-tenant loads
	moduleCache sync.Map  // int64 (tenant id) -> map[string]bool
)

// ReloadModules wires the store and refreshes the default tenant's entitlements.
// On first run (no rows yet) it seeds tenant 1 with every add-on enabled, so an
// existing single-install keeps the full dashboard; new customer tenants start
// base-only (EnabledModules defaults every add-on to false).
func ReloadModules(db *store.DB) {
	moduleDB = db
	if has, err := db.HasAnyModuleRows(1); err == nil && !has {
		for _, k := range module.AddOnKeys() {
			_ = db.SetModule(1, k, true)
		}
	}
	moduleCache = sync.Map{}
	reloadTenant(1)
}

// reloadTenant loads (and caches) the enabled add-on set for one tenant.
func reloadTenant(tid int64) map[string]bool {
	if moduleDB == nil {
		return map[string]bool{}
	}
	en, err := moduleDB.EnabledModules(tid)
	if err != nil || en == nil {
		en = map[string]bool{}
	}
	moduleCache.Store(tid, en)
	return en
}

// tenantModules returns the cached enabled set for a tenant, loading it on miss.
func tenantModules(tid int64) map[string]bool {
	if v, ok := moduleCache.Load(tid); ok {
		return v.(map[string]bool)
	}
	return reloadTenant(tid)
}

// hasModuleForTenant reports whether a product is enabled for a specific tenant.
// Core products are always on; add-ons depend on that tenant's entitlements.
func hasModuleForTenant(tid int64, key string) bool {
	if module.IsCore(key) {
		return true
	}
	return tenantModules(tid)[key]
}

// hasModule is the default-tenant (1) entitlement check. It exists so the template
// funcMap has a "hasModule" at parse time; per-request rendering overrides it with
// a closure bound to the operator's selected tenant (see Server.render). Route
// gating uses hasModuleForTenant(currentTenant) directly.
func hasModule(key string) bool { return hasModuleForTenant(1, key) }
