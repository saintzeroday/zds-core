package attackpath

import (
	"fmt"
	"runtime"
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/model"
)

// flatSubnet builds a fully connected graph of n hosts, like one flat /24.
// Every host also gets a duplicate credential edge to every neighbor.
func flatSubnet(t *testing.T, n, entries, critical int) *Graph {
	t.Helper()
	g := NewGraph()
	for i := 0; i < n; i++ {
		crit := "medium"
		if i >= n-critical {
			crit = "critical"
		}
		id := fmt.Sprintf("h%02d", i)
		g.AddNode(&AssetNode{ID: id, Hostname: id, Criticality: crit, InternetFacing: i < entries})
	}
	for _, et := range []EdgeType{EdgeNetwork, EdgeCredential} {
		for i := 0; i < n; i++ {
			for j := 0; j < n; j++ {
				if i != j {
					g.AddEdge(&AssetEdge{SourceID: fmt.Sprintf("h%02d", i), TargetID: fmt.Sprintf("h%02d", j), EdgeType: et})
				}
			}
		}
	}
	return g
}

func TestFindPathsFlatSubnetBounded(t *testing.T) {
	tests := []struct {
		name                 string
		n, entries, critical int
		wantPairs            int
	}{
		// the promo-demo shape that exhausted 27 GB before the fix
		{name: "11 hosts, 2 entries, 5 critical", n: 11, entries: 2, critical: 5, wantPairs: 10},
		{name: "60 hosts, 5 entries, 10 critical", n: 60, entries: 5, critical: 10, wantPairs: 50},
		// 400 pairs x 3 routes = 1,200 candidates, well past the 500 alternate cap
		{name: "254 hosts, 20 entries, 20 critical", n: 254, entries: 20, critical: 20, wantPairs: 400},
		// 1,600 pairs: primary coverage alone exceeds the old 500 total cap
		{name: "254 hosts, 40 entries, 40 critical", n: 254, entries: 40, critical: 40, wantPairs: 1600},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := flatSubnet(t, tt.n, tt.entries, tt.critical)
			a := NewAnalyzer(g)

			start := time.Now()
			result := a.FindPaths(1)
			if d := time.Since(start); d > 10*time.Second {
				t.Errorf("FindPaths() took %s, want < 10s", d)
			}

			if max := a.MaxPrimaryPaths + a.MaxAlternatePaths; result.TotalPaths > max {
				t.Errorf("FindPaths().TotalPaths = %d, want <= %d", result.TotalPaths, max)
			}
			if result.ReachablePairs != tt.wantPairs {
				t.Errorf("FindPaths().ReachablePairs = %d, want %d", result.ReachablePairs, tt.wantPairs)
			}
			if result.CoveredPairs != tt.wantPairs || result.OmittedPairs != 0 {
				t.Errorf("FindPaths() covered %d / omitted %d pairs, want %d / 0", result.CoveredPairs, result.OmittedPairs, tt.wantPairs)
			}
			if result.ReachableTargets != tt.critical {
				t.Errorf("FindPaths().ReachableTargets = %d, want %d", result.ReachableTargets, tt.critical)
			}

			pairs := make(map[pairKey]int)
			primaries := 0
			for _, p := range result.Paths {
				pairs[pairKey{p.EntryPoint, p.Target}]++
				if p.Kind == RoutePrimary {
					primaries++
				}
				if len(p.Steps) < 2 || len(p.Steps) > a.maxDepth+1 {
					t.Errorf("path %s has %d steps, want 2..%d", p.Name, len(p.Steps), a.maxDepth+1)
				}
			}
			if primaries != tt.wantPairs {
				t.Errorf("primary routes = %d, want one per pair (%d)", primaries, tt.wantPairs)
			}
			if len(pairs) != tt.wantPairs {
				t.Errorf("routes cover %d entry/target pairs, want %d", len(pairs), tt.wantPairs)
			}
			for k, c := range pairs {
				if c > a.MaxPathsPerPair {
					t.Errorf("pair %v has %d paths, want <= %d", k, c, a.MaxPathsPerPair)
				}
			}
		})
	}
}

func TestFindPathsPrimaryBeforeAlternates(t *testing.T) {
	g := flatSubnet(t, 11, 2, 5)
	result := NewAnalyzer(g).FindPaths(1)
	if result.TotalPaths == 0 {
		t.Fatal("FindPaths() found 0 paths, want > 0")
	}
	seenAlt := false
	prev := 0
	for _, p := range result.Paths {
		switch p.Kind {
		case RoutePrimary:
			if seenAlt {
				t.Fatalf("primary path %s after an alternate, want all primaries first", p.Name)
			}
			if len(p.Steps) != 2 {
				t.Errorf("primary path %s has %d steps, want 2 (direct hop in a mesh)", p.Name, len(p.Steps))
			}
		case RouteAlternate:
			seenAlt = true
			if len(p.Steps) < prev {
				t.Fatalf("alternate %s has %d steps after a %d-step one, want non-decreasing", p.Name, len(p.Steps), prev)
			}
			prev = len(p.Steps)
		default:
			t.Errorf("path %s Kind = %q, want primary or alternate", p.Name, p.Kind)
		}
	}
	if !seenAlt {
		t.Error("no alternate routes in an 11-host mesh, want some")
	}
}

func TestFindPathsAlternatesDistinct(t *testing.T) {
	g := flatSubnet(t, 11, 2, 5)
	result := NewAnalyzer(g).FindPaths(1)
	seen := make(map[string]bool)
	for _, p := range result.Paths {
		sig := p.EntryPoint + "|" + stepSig(p.Steps)
		if seen[sig] {
			t.Errorf("route %s duplicates an earlier route", p.Name)
		}
		seen[sig] = true
	}
}

func TestFindPathsDeterministic(t *testing.T) {
	route := func() []string {
		g := flatSubnet(t, 60, 5, 10)
		var out []string
		for _, p := range NewAnalyzer(g).FindPaths(1).Paths {
			out = append(out, p.Kind+":"+stepSig(p.Steps))
		}
		return out
	}
	first := route()
	for i := 0; i < 3; i++ {
		got := route()
		if len(got) != len(first) {
			t.Fatalf("run %d: %d paths, want %d", i, len(got), len(first))
		}
		for j := range got {
			if got[j] != first[j] {
				t.Fatalf("run %d: path %d = %q, want %q", i, j, got[j], first[j])
			}
		}
	}
}

func TestFindPathsExpansionBudget(t *testing.T) {
	// a critical target reachable only through a long chain behind a dense
	// subnet, so the budget runs out before alternate quotas fill
	g := flatSubnet(t, 40, 1, 0)
	prev := "h39"
	for i := 0; i < 8; i++ {
		id := fmt.Sprintf("chain%d", i)
		crit := "low"
		if i == 7 {
			crit = "critical"
		}
		g.AddNode(&AssetNode{ID: id, Hostname: id, Criticality: crit})
		g.AddEdge(&AssetEdge{SourceID: prev, TargetID: id, EdgeType: EdgeLateral})
		prev = id
	}
	a := NewAnalyzer(g)
	a.MaxExpansions = 10_000
	result := a.FindPaths(1)
	if !result.Truncated || !hasReason(result, TruncExpansions) {
		t.Errorf("FindPaths() Truncated=%v reasons=%v, want %s", result.Truncated, result.TruncationReasons, TruncExpansions)
	}
	// the far target must still appear via its primary shortest route
	found := false
	for _, p := range result.Paths {
		if p.Target == "chain7" && p.Kind == RoutePrimary {
			found = true
			if len(p.Steps) != 10 {
				t.Errorf("primary path to chain7 has %d steps, want 10", len(p.Steps))
			}
		}
	}
	if !found {
		t.Error("no primary path to chain7 after budget ran out")
	}
	if result.CoveredPairs != result.ReachablePairs {
		t.Errorf("covered %d of %d pairs, want all", result.CoveredPairs, result.ReachablePairs)
	}
}

func TestFindPathsAlternateCap(t *testing.T) {
	g := flatSubnet(t, 30, 10, 10)
	a := NewAnalyzer(g)
	a.MaxAlternatePaths = 25
	result := a.FindPaths(1)
	if want := result.ReachablePairs + 25; result.TotalPaths != want {
		t.Errorf("FindPaths().TotalPaths = %d, want %d (all primaries + 25 alternates)", result.TotalPaths, want)
	}
	if !hasReason(result, TruncAlternateCap) {
		t.Errorf("TruncationReasons = %v, want %s", result.TruncationReasons, TruncAlternateCap)
	}
}

func TestFindPathsPrimaryCapReportsOmissions(t *testing.T) {
	g := flatSubnet(t, 30, 10, 10)
	a := NewAnalyzer(g)
	a.MaxPrimaryPaths = 40
	result := a.FindPaths(1)
	if result.ReachablePairs != 100 {
		t.Fatalf("ReachablePairs = %d, want 100", result.ReachablePairs)
	}
	if result.OmittedPairs != 60 {
		t.Errorf("OmittedPairs = %d, want 60", result.OmittedPairs)
	}
	if !result.Truncated || !hasReason(result, TruncPrimaryCap) {
		t.Errorf("Truncated=%v reasons=%v, want %s", result.Truncated, result.TruncationReasons, TruncPrimaryCap)
	}
}

func TestFindPathsNotTruncatedWhenComplete(t *testing.T) {
	result := NewAnalyzer(makeTestGraph(t)).FindPaths(1)
	if result.Truncated || len(result.TruncationReasons) != 0 {
		t.Errorf("Truncated=%v reasons=%v on a 3-node graph, want false/none", result.Truncated, result.TruncationReasons)
	}
}

// TestFindPathsMemoryCeiling guards against a return of unbounded
// enumeration: the worst synthetic graph must stay far below the tens of GB
// the old search used. Allocation totals are deterministic enough to assert.
func TestFindPathsMemoryCeiling(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping allocation-heavy test in -short mode")
	}
	g := flatSubnet(t, 254, 20, 20)
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	result := NewAnalyzer(g).FindPaths(1)
	runtime.ReadMemStats(&after)

	const ceiling = 64 << 20
	got := after.TotalAlloc - before.TotalAlloc
	t.Logf("254-host mesh: %d paths, %d MB allocated", result.TotalPaths, got>>20)
	if got > ceiling {
		t.Errorf("FindPaths() allocated %d MB, want <= %d MB", got>>20, ceiling>>20)
	}
	if result.TotalPaths == 0 {
		t.Error("FindPaths() found 0 paths, want > 0")
	}
}

func hasReason(r *AnalysisResult, reason string) bool {
	for _, x := range r.TruncationReasons {
		if x == reason {
			return true
		}
	}
	return false
}

func TestNeighborsDedup(t *testing.T) {
	g := NewGraph()
	g.AddNode(&AssetNode{ID: "a"})
	g.AddNode(&AssetNode{ID: "b"})
	g.AddEdge(&AssetEdge{SourceID: "a", TargetID: "b", EdgeType: EdgeNetwork})
	g.AddEdge(&AssetEdge{SourceID: "a", TargetID: "b", EdgeType: EdgeCredential})

	if got := len(g.Neighbors("a")); got != 1 {
		t.Errorf("Neighbors(a) = %d nodes, want 1", got)
	}
	if got := len(g.EdgesFrom("a")); got != 2 {
		t.Errorf("EdgesFrom(a) = %d edges, want 2", got)
	}
}

type fakeSource struct {
	assets   map[string][]model.Asset
	findings map[int64][]model.Finding
}

func (f fakeSource) ListAssets(context string, _ ...int64) ([]model.Asset, error) {
	return f.assets[context], nil
}

func (f fakeSource) ListFindingsByAsset(id int64) ([]model.Finding, error) {
	return f.findings[id], nil
}

func TestBuildGraph(t *testing.T) {
	src := fakeSource{
		assets: map[string][]model.Asset{
			"internal": {
				{ID: 1, Hostname: "web", IPAddress: "10.0.0.1", Context: "internal", IsInternetFacing: true},
				{ID: 2, Hostname: "dc", IPAddress: "10.0.0.2", Context: "internal", Criticality: "critical"},
				{ID: 3, Hostname: "other", IPAddress: "10.0.1.3", Context: "internal"},
			},
		},
		findings: map[int64][]model.Finding{
			1: {{Title: "Weak password policy"}, {CVEID: "CVE-2024-0001"}},
		},
	}
	g, n, err := BuildGraph(src, 1)
	if err != nil {
		t.Fatalf("BuildGraph() error = %v", err)
	}
	if n != 3 {
		t.Errorf("BuildGraph() assets = %d, want 3", n)
	}
	if got := len(g.EdgesFrom("1")); got != 2 {
		t.Errorf("EdgesFrom(1) = %d, want 2 (network + credential)", got)
	}
	if got := len(g.EdgesFrom("2")); got != 1 {
		t.Errorf("EdgesFrom(2) = %d, want 1 (network)", got)
	}
	if got := len(g.EdgesFrom("3")); got != 0 {
		t.Errorf("EdgesFrom(3) = %d, want 0 (different /24)", got)
	}
	if v := g.GetNode("1").Vulnerabilities; len(v) != 1 || v[0] != "CVE-2024-0001" {
		t.Errorf("node 1 vulns = %v, want [CVE-2024-0001]", v)
	}
}
