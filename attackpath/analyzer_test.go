package attackpath

import "testing"

func TestFindPathsTwoHop(t *testing.T) {
	g := makeTestGraph(t)
	a := NewAnalyzer(g)
	result := a.FindPaths(1)

	if result.TotalPaths == 0 {
		t.Fatal("FindPaths() found 0 paths, want at least 1")
	}
	if result.TenantID != 1 {
		t.Errorf("FindPaths().TenantID = %d, want 1", result.TenantID)
	}
	if result.AssetsAtRisk == 0 {
		t.Error("FindPaths().AssetsAtRisk = 0, want > 0")
	}

	// verify path goes from web-01 to dc-01
	found := false
	for _, p := range result.Paths {
		if p.EntryPoint == "web-01" && p.Target == "dc-01" {
			found = true
			if len(p.Steps) != 3 {
				t.Errorf("path steps = %d, want 3", len(p.Steps))
			}
		}
	}
	if !found {
		t.Error("expected path from web-01 to dc-01 not found")
	}
}

func TestFindPathsNoEntryPoints(t *testing.T) {
	g := NewGraph()
	g.AddNode(&AssetNode{ID: "internal", Criticality: "critical"})
	a := NewAnalyzer(g)
	result := a.FindPaths(1)
	if result.TotalPaths != 0 {
		t.Errorf("FindPaths() with no entry points = %d paths, want 0", result.TotalPaths)
	}
}

func TestFindPathsNoTargets(t *testing.T) {
	g := NewGraph()
	g.AddNode(&AssetNode{ID: "web", InternetFacing: true, Hostname: "web", Criticality: "low"})
	g.AddNode(&AssetNode{ID: "app", Hostname: "app", Criticality: "low"})
	g.AddEdge(&AssetEdge{SourceID: "web", TargetID: "app", EdgeType: EdgeNetwork})
	a := NewAnalyzer(g)
	result := a.FindPaths(1)
	if result.TotalPaths != 0 {
		t.Errorf("FindPaths() with no critical targets = %d paths, want 0", result.TotalPaths)
	}
}

func TestFindPathsMultiplePaths(t *testing.T) {
	g := NewGraph()
	g.AddNode(&AssetNode{ID: "entry", Hostname: "entry", InternetFacing: true, Criticality: "low"})
	g.AddNode(&AssetNode{ID: "mid-a", Hostname: "mid-a", Criticality: "medium"})
	g.AddNode(&AssetNode{ID: "mid-b", Hostname: "mid-b", Criticality: "medium"})
	g.AddNode(&AssetNode{ID: "target", Hostname: "target", Criticality: "critical"})

	g.AddEdge(&AssetEdge{SourceID: "entry", TargetID: "mid-a", EdgeType: EdgeNetwork})
	g.AddEdge(&AssetEdge{SourceID: "entry", TargetID: "mid-b", EdgeType: EdgeNetwork})
	g.AddEdge(&AssetEdge{SourceID: "mid-a", TargetID: "target", EdgeType: EdgeLateral})
	g.AddEdge(&AssetEdge{SourceID: "mid-b", TargetID: "target", EdgeType: EdgeCredential})

	a := NewAnalyzer(g)
	result := a.FindPaths(1)
	if result.TotalPaths < 2 {
		t.Errorf("FindPaths() with two routes = %d paths, want >= 2", result.TotalPaths)
	}
}

func TestRiskScoring(t *testing.T) {
	a := &Analyzer{maxDepth: 10}

	tests := []struct {
		name     string
		steps    []AttackStep
		wantMin  float64
		wantMax  float64
	}{
		{
			name: "critical severity",
			steps: []AttackStep{
				{Severity: "critical"},
			},
			wantMin: 10.0,
			wantMax: 10.0,
		},
		{
			name: "high severity",
			steps: []AttackStep{
				{Severity: "high"},
			},
			wantMin: 7.5,
			wantMax: 7.5,
		},
		{
			name: "medium severity",
			steps: []AttackStep{
				{Severity: "medium"},
			},
			wantMin: 5.0,
			wantMax: 5.0,
		},
		{
			name: "low severity",
			steps: []AttackStep{
				{Severity: "low"},
			},
			wantMin: 2.5,
			wantMax: 2.5,
		},
		{
			name: "combined risk",
			steps: []AttackStep{
				{Severity: "high"},
				{Severity: "critical"},
			},
			wantMin: 17.5,
			wantMax: 17.5,
		},
		{
			name: "unknown severity defaults to 2.5",
			steps: []AttackStep{
				{Severity: "unknown"},
			},
			wantMin: 2.5,
			wantMax: 2.5,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := a.AnalyzePath(tt.steps)
			if path.TotalRisk < tt.wantMin || path.TotalRisk > tt.wantMax {
				t.Errorf("AnalyzePath().TotalRisk = %v, want between %v and %v", path.TotalRisk, tt.wantMin, tt.wantMax)
			}
		})
	}
}

func TestMITREMapping(t *testing.T) {
	a := &Analyzer{maxDepth: 10}

	tests := []struct {
		action   string
		wantID   string
		wantName string
	}{
		{"exploit", "T1190", "Exploit Public-Facing Application"},
		{"lateral", "T1021", "Remote Services"},
		{"credential", "T1078", "Valid Accounts"},
		{"trust", "T1199", "Trusted Relationship"},
	}

	for _, tt := range tests {
		t.Run(tt.action, func(t *testing.T) {
			path := a.AnalyzePath([]AttackStep{{Action: tt.action, Severity: "medium"}})
			if len(path.Steps) == 0 {
				t.Fatal("AnalyzePath returned no steps")
			}
			tech := path.Steps[0].Technique
			if tech.ID != tt.wantID {
				t.Errorf("technique ID = %q, want %q", tech.ID, tt.wantID)
			}
			if tech.Name != tt.wantName {
				t.Errorf("technique Name = %q, want %q", tech.Name, tt.wantName)
			}
		})
	}
}

func TestLikelihoodClassification(t *testing.T) {
	a := &Analyzer{maxDepth: 10}

	tests := []struct {
		name           string
		steps          []AttackStep
		wantLikelihood string
	}{
		{
			name:           "high likelihood",
			steps:          []AttackStep{{Severity: "critical"}, {Severity: "critical"}, {Severity: "medium"}},
			wantLikelihood: "high",
		},
		{
			name:           "medium likelihood",
			steps:          []AttackStep{{Severity: "high"}, {Severity: "medium"}},
			wantLikelihood: "medium",
		},
		{
			name:           "low likelihood",
			steps:          []AttackStep{{Severity: "low"}},
			wantLikelihood: "low",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := a.AnalyzePath(tt.steps)
			if path.Likelihood != tt.wantLikelihood {
				t.Errorf("AnalyzePath().Likelihood = %q, want %q", path.Likelihood, tt.wantLikelihood)
			}
		})
	}
}

func TestTopEntryPoints(t *testing.T) {
	g := makeTestGraph(t)
	a := NewAnalyzer(g)
	result := a.FindPaths(1)

	if len(result.TopEntryPoints) == 0 {
		t.Error("FindPaths().TopEntryPoints is empty, want at least 1")
	}
}
