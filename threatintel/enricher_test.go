package threatintel

import (
	"testing"
)

func TestEnrichFindingWithIOCHits(t *testing.T) {
	db := mustOpenDB(t)
	seedIOC(t, db, 1, IOCTypeCVE, "cve-2021-44228", "nvd", "critical")
	seedIOC(t, db, 1, IOCTypeIP, "203.0.113.50", "c2-feed", "high")

	e := NewEnricher(db)
	result, err := e.EnrichFinding(1, 100, "CVE-2021-44228", "203.0.113.50", nil)
	if err != nil {
		t.Fatalf("EnrichFinding() error = %v", err)
	}
	if result.FindingID != 100 {
		t.Errorf("FindingID = %d, want 100", result.FindingID)
	}
	if len(result.MatchingIOCs) != 2 {
		t.Errorf("MatchingIOCs count = %d, want 2", len(result.MatchingIOCs))
	}
	// CVE(25) + IP(30) = 55
	if result.ThreatScore != 55 {
		t.Errorf("ThreatScore = %d, want 55", result.ThreatScore)
	}
}

func TestEnrichFindingThreatScoreCap(t *testing.T) {
	db := mustOpenDB(t)
	// Seed enough IOCs to exceed 100.
	seedIOC(t, db, 1, IOCTypeIP, "1.1.1.1", "c2", "critical")
	seedIOC(t, db, 1, IOCTypeDomain, "evil.com", "blocklist", "high")
	seedIOC(t, db, 1, IOCTypeCVE, "cve-2023-0001", "nvd", "critical")
	seedIOC(t, db, 1, IOCTypeHashSHA256, "a"+"b"+"c"+"d"+"e"+"f"+"0"+"1"+"2"+"3"+"4"+"5"+"6"+"7"+"8"+"9"+"a"+"b"+"c"+"d"+"e"+"f"+"0"+"1"+"2"+"3"+"4"+"5"+"6"+"7"+"8"+"9"+"a"+"b"+"c"+"d"+"e"+"f"+"0"+"1"+"2"+"3"+"4"+"5"+"6"+"7"+"8"+"9"+"a"+"b"+"c"+"d"+"e"+"f"+"0"+"1"+"2"+"3"+"4"+"5"+"6"+"7", "malware-db", "critical")

	e := NewEnricher(db)
	result, err := e.EnrichFinding(1, 200, "CVE-2023-0001", "1.1.1.1", []string{"evil.com"})
	if err != nil {
		t.Fatalf("EnrichFinding() error = %v", err)
	}
	if result.ThreatScore > 100 {
		t.Errorf("ThreatScore = %d, want <= 100", result.ThreatScore)
	}
}

func TestEnrichFindingNoMatches(t *testing.T) {
	db := mustOpenDB(t)

	e := NewEnricher(db)
	result, err := e.EnrichFinding(1, 300, "CVE-9999-9999", "192.168.1.1", nil)
	if err != nil {
		t.Fatalf("EnrichFinding() error = %v", err)
	}
	if len(result.MatchingIOCs) != 0 {
		t.Errorf("MatchingIOCs count = %d, want 0", len(result.MatchingIOCs))
	}
	if result.ThreatScore != 0 {
		t.Errorf("ThreatScore = %d, want 0", result.ThreatScore)
	}
}

func TestComputeThreatScore(t *testing.T) {
	tests := []struct {
		name  string
		iocs  []IOCEntry
		want  int
	}{
		{
			name: "c2 ip",
			iocs: []IOCEntry{{Type: IOCTypeIP}},
			want: 30,
		},
		{
			name: "malware hash",
			iocs: []IOCEntry{{Type: IOCTypeHashSHA256}},
			want: 25,
		},
		{
			name: "malicious url",
			iocs: []IOCEntry{{Type: IOCTypeURL}},
			want: 20,
		},
		{
			name: "malicious domain",
			iocs: []IOCEntry{{Type: IOCTypeDomain}},
			want: 15,
		},
		{
			name: "exploited cve",
			iocs: []IOCEntry{{Type: IOCTypeCVE}},
			want: 25,
		},
		{
			name: "other type",
			iocs: []IOCEntry{{Type: IOCTypeEmail}},
			want: 10,
		},
		{
			name: "capped at 100",
			iocs: []IOCEntry{
				{Type: IOCTypeIP},
				{Type: IOCTypeIP},
				{Type: IOCTypeIP},
				{Type: IOCTypeCVE},
			},
			want: 100,
		},
		{
			name: "empty",
			iocs: nil,
			want: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := computeThreatScore(tt.iocs)
			if got != tt.want {
				t.Errorf("computeThreatScore() = %d, want %d", got, tt.want)
			}
		})
	}
}
