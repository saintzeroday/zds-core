package store

import (
	"testing"

	"github.com/saintzeroday/zds-core/module"
)

func TestEnabledModulesDefaultsOff(t *testing.T) {
	db := mustOpen(t)
	en, err := db.EnabledModules(1)
	if err != nil {
		t.Fatalf("EnabledModules() error = %v", err)
	}
	if len(en) != len(module.AddOnKeys()) {
		t.Errorf("EnabledModules size = %d, want %d add-ons", len(en), len(module.AddOnKeys()))
	}
	for k, on := range en {
		if on {
			t.Errorf("add-on %q should default off (opt-in)", k)
		}
	}
	if has, _ := db.HasAnyModuleRows(1); has {
		t.Error("HasAnyModuleRows = true on a fresh DB, want false")
	}
}

func TestSetModuleToggles(t *testing.T) {
	db := mustOpen(t)
	if err := db.SetModule(1, "edr", true); err != nil {
		t.Fatalf("SetModule(edr,true) error = %v", err)
	}
	en, _ := db.EnabledModules(1)
	if !en["edr"] {
		t.Error("edr should be enabled after SetModule(true)")
	}
	if en["itdr"] {
		t.Error("itdr should remain off")
	}
	if has, _ := db.HasAnyModuleRows(1); !has {
		t.Error("HasAnyModuleRows should be true after a SetModule")
	}
	if err := db.SetModule(1, "edr", false); err != nil {
		t.Fatalf("SetModule(edr,false) error = %v", err)
	}
	en, _ = db.EnabledModules(1)
	if en["edr"] {
		t.Error("edr should be disabled after SetModule(false)")
	}
}
