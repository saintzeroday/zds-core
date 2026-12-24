// analyzer.go implements the core attack path discovery algorithm.
//
// Enumerating every simple path is exponential — one flat /24 of 11 hosts has
// millions — so selection is bounded and runs in two stages:
//
//  1. Primary coverage: a BFS from each internet-facing entry finds every
//     critical target reachable within maxDepth hops, and one shortest route
//     is kept for every reachable (entry, target) pair. Coverage has its own
//     cap (MaxPrimaryPaths); pairs beyond it are counted in OmittedPairs, never
//     dropped silently.
//  2. Alternate routes: iterative-deepening DFS (shortest first) adds up to
//     MaxPathsPerPair-1 further distinct routes per pair, from a separate
//     MaxAlternatePaths budget, stopping after MaxExpansions node visits.
//
// Hitting any bound sets AnalysisResult.Truncated and names the bound in
// TruncationReasons. Results are routes, not an exhaustive path list.
//
// Scoring:
//   - critical = 10.0, high = 7.5, medium = 5.0, low = 2.5
//   - Total risk = sum of step scores
//   - Likelihood: >=20 = high, >=10 = medium, <10 = low
//   - Paths with total risk >= 15 are counted as "critical paths"
//
// MITRE mapping: action keywords (exploit, lateral, credential, trust) map to
// specific ATT&CK techniques for reporting context.
package attackpath

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// severityWeight maps severity strings to numeric risk weights.
var severityWeight = map[string]float64{
	"critical": 10.0,
	"high":     7.5,
	"medium":   5.0,
	"low":      2.5,
}

// techniqueMap maps action keywords to MITRE ATT&CK techniques.
var techniqueMap = map[string]ATTCKTechnique{
	"exploit": {
		ID:     "T1190",
		Name:   "Exploit Public-Facing Application",
		Tactic: "initial-access",
	},
	"lateral": {
		ID:     "T1021",
		Name:   "Remote Services",
		Tactic: "lateral-movement",
	},
	"credential": {
		ID:     "T1078",
		Name:   "Valid Accounts",
		Tactic: "defense-evasion",
	},
	"trust": {
		ID:     "T1199",
		Name:   "Trusted Relationship",
		Tactic: "initial-access",
	},
}

// Default search bounds. They cap memory and time regardless of graph shape.
const (
	DefaultMaxPrimaryPaths   = 5000
	DefaultMaxAlternatePaths = 500
	DefaultMaxPathsPerPair   = 3
	DefaultMaxExpansions     = 2_000_000
)

// Truncation reasons reported in AnalysisResult.TruncationReasons.
const (
	TruncPrimaryCap   = "primary_route_cap"
	TruncAlternateCap = "alternate_route_cap"
	TruncExpansions   = "expansion_limit"
)

// Route kinds reported in AttackPath.Kind.
const (
	RoutePrimary   = "primary"
	RouteAlternate = "alternate"
)

// Analyzer discovers attack paths through a graph.
type Analyzer struct {
	Graph    *Graph
	maxDepth int

	MaxPrimaryPaths   int // shortest routes kept, one per reachable (entry, target) pair
	MaxAlternatePaths int // additional routes kept beyond the primary ones
	MaxPathsPerPair   int // routes kept per (entry, target) pair, primary included
	MaxExpansions     int // node visits before the alternate-route search gives up
}

// NewAnalyzer creates an analyzer with default depth limit of 10 and default bounds.
func NewAnalyzer(g *Graph) *Analyzer {
	return &Analyzer{
		Graph:             g,
		maxDepth:          10,
		MaxPrimaryPaths:   DefaultMaxPrimaryPaths,
		MaxAlternatePaths: DefaultMaxAlternatePaths,
		MaxPathsPerPair:   DefaultMaxPathsPerPair,
		MaxExpansions:     DefaultMaxExpansions,
	}
}

type pairKey struct{ entry, target string }

// search holds the mutable state of one FindPaths run.
type search struct {
	a            *Analyzer
	tenantID     int64
	targets      map[string]bool
	limit        int // current iterative-deepening depth
	entry        string
	paths        []AttackPath
	alternates   int
	pairCount    map[pairKey]int
	primarySig   map[pairKey]string // node sequence of each pair's primary route
	visited      map[string]bool
	edges        map[string][]*AssetEdge // deduped adjacency, built once
	stackIDs     []string                // current DFS path
	stackActions []string                // action taken to reach each stackIDs entry
	expansions   int
	reached      bool // some node at depth == limit was visited this pass
	stopped      bool // a global bound was hit
	reasons      []string
}

// FindPaths selects bounded attack routes from internet-facing nodes to
// critical nodes and returns a complete analysis result. Every reachable
// (entry, target) pair gets its shortest route first; alternates follow,
// shortest first. See the package doc for the bounds.
func (a *Analyzer) FindPaths(tenantID int64) *AnalysisResult {
	start := time.Now()

	entryNodes := a.Graph.InternetFacingNodes()
	sort.Slice(entryNodes, func(i, j int) bool { return entryNodes[i].ID < entryNodes[j].ID })
	criticalNodes := a.Graph.CriticalNodes()

	criticalSet := make(map[string]bool, len(criticalNodes))
	for _, n := range criticalNodes {
		criticalSet[n.ID] = true
	}

	st := &search{
		a:          a,
		tenantID:   tenantID,
		targets:    criticalSet,
		pairCount:  make(map[pairKey]int),
		primarySig: make(map[pairKey]string),
		visited:    make(map[string]bool),
		edges:      a.Graph.uniqueAdjacency(),
	}

	// stage 1: one shortest route for every reachable (entry, target) pair
	reachable := make(map[string][]string, len(entryNodes))
	reachedTargets := make(map[string]bool)
	reachablePairs, omittedPairs := 0, 0
	var active []string
	for _, e := range entryNodes {
		targets, parent := a.reachableTargets(e.ID, criticalSet, st.edges)
		reachable[e.ID] = targets
		if len(targets) > 0 {
			active = append(active, e.ID)
		}
		for _, t := range targets {
			reachablePairs++
			reachedTargets[t] = true
			if len(st.paths) >= a.MaxPrimaryPaths {
				omittedPairs++
				continue
			}
			steps := st.shortestPath(e.ID, t, parent)
			key := pairKey{e.ID, t}
			st.pairCount[key]++
			st.primarySig[key] = stepSig(steps)
			st.paths = append(st.paths, st.newPath(steps, RoutePrimary))
		}
	}
	if omittedPairs > 0 {
		st.reasons = append(st.reasons, TruncPrimaryCap)
	}

	// stage 2: alternate routes, shortest first. An entry is done once every
	// target it can reach has a full quota, or no longer path exists from it.
	if a.MaxPathsPerPair > 1 && a.MaxAlternatePaths > 0 {
		for st.limit = 1; st.limit <= a.maxDepth && len(active) > 0 && !st.stopped; st.limit++ {
			var next []string
			for _, id := range active {
				st.entry = id
				st.reached = false
				st.dfs(id, "exploit", 0)
				if st.stopped {
					break
				}
				if st.reached && !st.saturated(id, reachable[id]) {
					next = append(next, id)
				}
			}
			active = next
		}
	}

	allPaths := st.paths
	entryCount := make(map[string]int)
	assetsAtRisk := make(map[string]bool)
	coveredPairs := 0
	for _, c := range st.pairCount {
		if c > 0 {
			coveredPairs++
		}
	}

	// finalize paths: assign names, compute risk, track assets
	criticalCount := 0
	for i := range allPaths {
		p := &allPaths[i]
		p.Name = fmt.Sprintf("Path-%d", i+1)
		p.AnalyzedAt = time.Now()
		analyzed := a.AnalyzePath(p.Steps)
		p.TotalRisk = analyzed.TotalRisk
		p.Likelihood = analyzed.Likelihood
		p.Impact = analyzed.Impact

		if p.TotalRisk >= 15.0 {
			criticalCount++
		}
		for _, s := range p.Steps {
			assetsAtRisk[s.AssetID] = true
		}
		if len(p.Steps) > 0 {
			entryCount[p.EntryPoint]++
		}
	}

	// top entry points sorted by usage
	type ep struct {
		name  string
		count int
	}
	var eps []ep
	for name, count := range entryCount {
		eps = append(eps, ep{name, count})
	}
	sort.Slice(eps, func(i, j int) bool {
		if eps[i].count != eps[j].count {
			return eps[i].count > eps[j].count
		}
		return eps[i].name < eps[j].name
	})
	var topEntryPoints []string
	for _, e := range eps {
		topEntryPoints = append(topEntryPoints, e.name)
		if len(topEntryPoints) >= 5 {
			break
		}
	}

	return &AnalysisResult{
		TenantID:          tenantID,
		Paths:             allPaths,
		TotalPaths:        len(allPaths),
		CriticalPaths:     criticalCount,
		AssetsAtRisk:      len(assetsAtRisk),
		TopEntryPoints:    topEntryPoints,
		Truncated:         len(st.reasons) > 0,
		TruncationReasons: st.reasons,
		ReachablePairs:    reachablePairs,
		CoveredPairs:      coveredPairs,
		OmittedPairs:      omittedPairs,
		ReachableTargets:  len(reachedTargets),
		AnalyzedAt:        time.Now(),
		Duration:          time.Since(start),
	}
}

// newPath wraps steps as an unscored attack path of the given kind.
func (st *search) newPath(steps []AttackStep, kind string) AttackPath {
	return AttackPath{
		TenantID:   st.tenantID,
		Steps:      steps,
		EntryPoint: steps[0].Hostname,
		Target:     steps[len(steps)-1].Hostname,
		Kind:       kind,
	}
}

// stop halts the alternate-route search and records why.
func (st *search) stop(reason string) {
	st.stopped = true
	st.reasons = append(st.reasons, reason)
}

// stepSig returns the node sequence of a route, for de-duplication.
func stepSig(steps []AttackStep) string {
	ids := make([]string, len(steps))
	for i, s := range steps {
		ids[i] = s.AssetID
	}
	return strings.Join(ids, "\x00")
}

// reachableTargets returns the critical targets reachable from start within
// maxDepth hops (BFS order), excluding start itself, plus the BFS parent edge
// of every reached node for rebuilding shortest paths.
func (a *Analyzer) reachableTargets(start string, targets map[string]bool, edges map[string][]*AssetEdge) ([]string, map[string]*AssetEdge) {
	depth := map[string]int{start: 0}
	parent := make(map[string]*AssetEdge)
	queue := []string{start}
	var out []string
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		if depth[id] >= a.maxDepth {
			continue
		}
		for _, e := range edges[id] {
			if _, seen := depth[e.TargetID]; seen || a.Graph.GetNode(e.TargetID) == nil {
				continue
			}
			depth[e.TargetID] = depth[id] + 1
			parent[e.TargetID] = e
			if targets[e.TargetID] {
				out = append(out, e.TargetID)
			}
			queue = append(queue, e.TargetID)
		}
	}
	return out, parent
}

// shortestPath rebuilds the BFS path from entry to target as attack steps.
func (st *search) shortestPath(entry, target string, parent map[string]*AssetEdge) []AttackStep {
	var edges []*AssetEdge
	for id := target; id != entry; id = parent[id].SourceID {
		edges = append(edges, parent[id])
	}
	steps := []AttackStep{makeStep(st.a.Graph.GetNode(entry), "exploit", 1)}
	for i := len(edges) - 1; i >= 0; i-- {
		e := edges[i]
		steps = append(steps, makeStep(st.a.Graph.GetNode(e.TargetID), string(e.EdgeType), len(steps)+1))
	}
	return steps
}

// saturated reports whether every reachable target already has a full quota
// of paths from entry.
func (st *search) saturated(entry string, targets []string) bool {
	for _, t := range targets {
		if st.pairCount[pairKey{entry, t}] < st.a.MaxPathsPerPair {
			return false
		}
	}
	return true
}

// AnalyzePath computes risk, MITRE mapping, and likelihood for a path.
func (a *Analyzer) AnalyzePath(steps []AttackStep) *AttackPath {
	path := &AttackPath{
		Steps: make([]AttackStep, len(steps)),
	}
	copy(path.Steps, steps)

	var totalRisk float64
	for i := range path.Steps {
		s := &path.Steps[i]
		w, ok := severityWeight[s.Severity]
		if !ok {
			w = 2.5
		}
		s.RiskScore = w
		totalRisk += w

		if tech, ok := techniqueMap[s.Action]; ok {
			s.Technique = tech
		}
	}

	path.TotalRisk = totalRisk

	switch {
	case totalRisk >= 20.0:
		path.Likelihood = "high"
	case totalRisk >= 10.0:
		path.Likelihood = "medium"
	default:
		path.Likelihood = "low"
	}

	// impact based on whether target is critical
	path.Impact = "high"
	if totalRisk < 10.0 {
		path.Impact = "medium"
	}

	return path
}

// dfs extends the current path to nodeID. The path lives on a shared stack of
// node IDs and actions; attack steps are built only for recorded routes, so a
// visit allocates nothing. Alternate routes are recorded only at exactly
// depth == limit so each iterative-deepening pass adds only new, longer
// routes; a route identical to its pair's primary is skipped.
//
// The visited map prevents cycles. It uses backtracking so the same node can
// appear in different paths, just not in the same path twice. DFS continues
// past targets to find longer paths through them.
func (st *search) dfs(nodeID string, action string, depth int) {
	if st.stopped || st.visited[nodeID] {
		return
	}
	if st.a.Graph.GetNode(nodeID) == nil {
		return
	}

	st.expansions++
	if st.expansions > st.a.MaxExpansions {
		st.stop(TruncExpansions)
		return
	}

	st.visited[nodeID] = true
	st.stackIDs = append(st.stackIDs, nodeID)
	st.stackActions = append(st.stackActions, action)
	defer func() {
		st.visited[nodeID] = false
		st.stackIDs = st.stackIDs[:len(st.stackIDs)-1]
		st.stackActions = st.stackActions[:len(st.stackActions)-1]
	}()

	if depth == st.limit {
		st.reached = true
		key := pairKey{st.entry, nodeID}
		if st.targets[nodeID] && st.pairCount[key] < st.a.MaxPathsPerPair &&
			strings.Join(st.stackIDs, "\x00") != st.primarySig[key] {
			st.pairCount[key]++
			st.paths = append(st.paths, st.newPath(st.stackSteps(), RouteAlternate))
			st.alternates++
			if st.alternates >= st.a.MaxAlternatePaths {
				st.stop(TruncAlternateCap)
			}
		}
		return
	}

	for _, e := range st.edges[nodeID] {
		st.dfs(e.TargetID, string(e.EdgeType), depth+1)
		if st.stopped {
			return
		}
	}
}

// stackSteps builds attack steps for the current DFS stack.
func (st *search) stackSteps() []AttackStep {
	steps := make([]AttackStep, len(st.stackIDs))
	for i, id := range st.stackIDs {
		steps[i] = makeStep(st.a.Graph.GetNode(id), st.stackActions[i], i+1)
	}
	return steps
}

// makeStep builds the attack step for arriving at node via action.
func makeStep(node *AssetNode, action string, number int) AttackStep {
	severity := "medium"
	if len(node.Vulnerabilities) > 0 {
		severity = "high"
	}
	if node.Criticality == "critical" {
		severity = "critical"
	}

	step := AttackStep{
		StepNumber: number,
		AssetID:    node.ID,
		Hostname:   node.Hostname,
		Action:     action,
		Severity:   severity,
		Confidence: 0.8,
	}
	if len(node.Vulnerabilities) > 0 {
		step.CVEID = node.Vulnerabilities[0]
	}
	return step
}
