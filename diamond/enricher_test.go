package diamond

import "testing"

func TestNewTechniqueEnricher(t *testing.T) {
	te := NewTechniqueEnricher(nil)
	if te == nil {
		t.Fatal("NewTechniqueEnricher(nil) returned nil")
	}
}

func TestEnrichFiltersCatalog(t *testing.T) {
	// Verify the add function inside EnrichFindingTechniques only includes
	// techniques in the catalog. We test this through LookupTechnique directly.
	known := []string{"T1558.003", "T1190", "T1078"}
	unknown := []string{"T9999", "T0000"}

	for _, id := range known {
		if _, _, ok := LookupTechnique(id); !ok {
			t.Errorf("expected %s to be in catalog", id)
		}
	}
	for _, id := range unknown {
		if _, _, ok := LookupTechnique(id); ok {
			t.Errorf("expected %s to not be in catalog", id)
		}
	}
}
