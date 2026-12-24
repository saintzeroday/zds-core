package attackpath

import "testing"

func makeTestGraph(t *testing.T) *Graph {
	t.Helper()
	g := NewGraph()

	g.AddNode(&AssetNode{
		ID:             "web-01",
		Hostname:       "web-01",
		IPAddress:      "10.0.0.1",
		NodeType:       NodeAsset,
		Criticality:    "low",
		InternetFacing: true,
	})
	g.AddNode(&AssetNode{
		ID:          "app-01",
		Hostname:    "app-01",
		IPAddress:   "10.0.0.2",
		NodeType:    NodeAsset,
		Criticality: "medium",
	})
	g.AddNode(&AssetNode{
		ID:              "dc-01",
		Hostname:        "dc-01",
		IPAddress:       "10.0.0.3",
		NodeType:        NodeAsset,
		Criticality:     "critical",
		Services:        []string{"Domain Controller"},
		Vulnerabilities: []string{"CVE-2021-34527"},
	})

	g.AddEdge(&AssetEdge{
		SourceID:   "web-01",
		TargetID:   "app-01",
		EdgeType:   EdgeNetwork,
		Label:      "http",
		Confidence: 0.9,
	})
	g.AddEdge(&AssetEdge{
		SourceID:   "app-01",
		TargetID:   "dc-01",
		EdgeType:   EdgeLateral,
		Label:      "smb",
		Confidence: 0.8,
	})

	return g
}

func TestAddAndGetNode(t *testing.T) {
	g := NewGraph()
	g.AddNode(&AssetNode{ID: "n1", Hostname: "host-1"})

	got := g.GetNode("n1")
	if got == nil {
		t.Fatal("GetNode(n1) = nil, want node")
	}
	if got.Hostname != "host-1" {
		t.Errorf("GetNode(n1).Hostname = %q, want %q", got.Hostname, "host-1")
	}
}

func TestGetNodeNotFound(t *testing.T) {
	g := NewGraph()
	got := g.GetNode("missing")
	if got != nil {
		t.Errorf("GetNode(missing) = %v, want nil", got)
	}
}

func TestNodesCount(t *testing.T) {
	g := makeTestGraph(t)
	if got := g.NodesCount(); got != 3 {
		t.Errorf("NodesCount() = %d, want 3", got)
	}
}

func TestNeighbors(t *testing.T) {
	g := makeTestGraph(t)

	tests := []struct {
		name    string
		nodeID  string
		wantLen int
	}{
		{"web-01 has one neighbor", "web-01", 1},
		{"app-01 has one neighbor", "app-01", 1},
		{"dc-01 has no neighbors", "dc-01", 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := g.Neighbors(tt.nodeID)
			if len(got) != tt.wantLen {
				t.Errorf("Neighbors(%q) len = %d, want %d", tt.nodeID, len(got), tt.wantLen)
			}
		})
	}
}

func TestInternetFacingNodes(t *testing.T) {
	g := makeTestGraph(t)
	got := g.InternetFacingNodes()
	if len(got) != 1 {
		t.Fatalf("InternetFacingNodes() len = %d, want 1", len(got))
	}
	if got[0].ID != "web-01" {
		t.Errorf("InternetFacingNodes()[0].ID = %q, want %q", got[0].ID, "web-01")
	}
}

func TestCriticalNodes(t *testing.T) {
	g := makeTestGraph(t)
	got := g.CriticalNodes()
	if len(got) != 1 {
		t.Fatalf("CriticalNodes() len = %d, want 1", len(got))
	}
	if got[0].ID != "dc-01" {
		t.Errorf("CriticalNodes()[0].ID = %q, want %q", got[0].ID, "dc-01")
	}
}

func TestEdgesFrom(t *testing.T) {
	g := makeTestGraph(t)
	got := g.EdgesFrom("web-01")
	if len(got) != 1 {
		t.Fatalf("EdgesFrom(web-01) len = %d, want 1", len(got))
	}
	if got[0].TargetID != "app-01" {
		t.Errorf("EdgesFrom(web-01)[0].TargetID = %q, want %q", got[0].TargetID, "app-01")
	}
}

func TestNoInternetFacingNodes(t *testing.T) {
	g := NewGraph()
	g.AddNode(&AssetNode{ID: "internal", InternetFacing: false})
	got := g.InternetFacingNodes()
	if len(got) != 0 {
		t.Errorf("InternetFacingNodes() len = %d, want 0", len(got))
	}
}

func TestNoCriticalNodes(t *testing.T) {
	g := NewGraph()
	g.AddNode(&AssetNode{ID: "low", Criticality: "low"})
	got := g.CriticalNodes()
	if len(got) != 0 {
		t.Errorf("CriticalNodes() len = %d, want 0", len(got))
	}
}
