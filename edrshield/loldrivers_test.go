package edrshield

import (
	"os"
	"strings"
	"testing"
)

func TestParseLOLDriversFixture(t *testing.T) {
	data, err := os.ReadFile("../fixtures/loldrivers_sample.json")
	if err != nil {
		t.Fatalf("reading fixture: %v", err)
	}

	drivers, err := ParseLOLDrivers(data)
	if err != nil {
		t.Fatalf("ParseLOLDrivers() error = %v", err)
	}

	if len(drivers) == 0 {
		t.Fatal("ParseLOLDrivers() returned 0 drivers from fixture")
	}

	// All hashes should be lowercase
	for _, d := range drivers {
		if d.SHA256 != strings.ToLower(d.SHA256) {
			t.Errorf("SHA256 %q not lowercased", d.SHA256)
		}
	}
}

func TestBuiltInHighRiskBYOVDDrivers(t *testing.T) {
	drivers := BuiltInHighRiskBYOVDDrivers()
	if len(drivers) < 10 {
		t.Fatalf("BuiltInHighRiskBYOVDDrivers() returned %d entries, want at least 10", len(drivers))
	}
	found := false
	for _, d := range drivers {
		if d.FileName == "rtcore64.sys" {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("BuiltInHighRiskBYOVDDrivers() missing rtcore64.sys")
	}
}
