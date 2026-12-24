// graph.go implements the directed graph data structure used for attack path analysis.
//
// The graph stores nodes in a map (keyed by ID for O(1) lookup), edges in a
// flat slice, and an adjacency list keyed by source ID so Neighbors() and
// EdgesFrom() cost O(out-degree) instead of O(all edges). All operations are
// protected by an RWMutex for concurrent safety.
package attackpath

import "sync"

// Graph is a directed graph of asset nodes and edges.
type Graph struct {
	mu    sync.RWMutex
	nodes map[string]*AssetNode
	edges []*AssetEdge
	adj   map[string][]*AssetEdge
}

// NewGraph creates an empty attack graph.
func NewGraph() *Graph {
	return &Graph{
		nodes: make(map[string]*AssetNode),
		adj:   make(map[string][]*AssetEdge),
	}
}

// AddNode adds or replaces a node in the graph.
func (g *Graph) AddNode(n *AssetNode) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.nodes[n.ID] = n
}

// AddEdge adds a directed edge to the graph.
func (g *Graph) AddEdge(e *AssetEdge) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.edges = append(g.edges, e)
	g.adj[e.SourceID] = append(g.adj[e.SourceID], e)
}

// GetNode returns a node by ID or nil if not found.
func (g *Graph) GetNode(id string) *AssetNode {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.nodes[id]
}

// Neighbors returns the distinct nodes reachable from the given node via
// outgoing edges. A target linked by several edges (e.g. same-subnet plus
// credential reuse) is returned once, in first-edge order.
func (g *Graph) Neighbors(id string) []*AssetNode {
	g.mu.RLock()
	defer g.mu.RUnlock()
	var out []*AssetNode
	for _, e := range g.uniqueEdgesFrom(id) {
		if n, ok := g.nodes[e.TargetID]; ok {
			out = append(out, n)
		}
	}
	return out
}

// uniqueAdjacency returns uniqueEdgesFrom for every source node.
func (g *Graph) uniqueAdjacency() map[string][]*AssetEdge {
	g.mu.RLock()
	defer g.mu.RUnlock()
	out := make(map[string][]*AssetEdge, len(g.adj))
	for id := range g.adj {
		out[id] = g.uniqueEdgesFrom(id)
	}
	return out
}

// uniqueEdgesFrom returns the first outgoing edge to each distinct target.
// Caller must hold g.mu.
func (g *Graph) uniqueEdgesFrom(id string) []*AssetEdge {
	edges := g.adj[id]
	seen := make(map[string]bool, len(edges))
	out := make([]*AssetEdge, 0, len(edges))
	for _, e := range edges {
		if seen[e.TargetID] {
			continue
		}
		seen[e.TargetID] = true
		out = append(out, e)
	}
	return out
}

// NodesCount returns the number of nodes in the graph.
func (g *Graph) NodesCount() int {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return len(g.nodes)
}

// InternetFacingNodes returns all nodes with InternetFacing=true.
func (g *Graph) InternetFacingNodes() []*AssetNode {
	g.mu.RLock()
	defer g.mu.RUnlock()
	var out []*AssetNode
	for _, n := range g.nodes {
		if n.InternetFacing {
			out = append(out, n)
		}
	}
	return out
}

// CriticalNodes returns all nodes with Criticality="critical".
func (g *Graph) CriticalNodes() []*AssetNode {
	g.mu.RLock()
	defer g.mu.RUnlock()
	var out []*AssetNode
	for _, n := range g.nodes {
		if n.Criticality == "critical" {
			out = append(out, n)
		}
	}
	return out
}

// EdgesFrom returns all edges originating from the given node.
func (g *Graph) EdgesFrom(id string) []*AssetEdge {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return append([]*AssetEdge(nil), g.adj[id]...)
}
