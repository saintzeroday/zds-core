package attackpath

import "testing"

func TestClassifyTier0DomainController(t *testing.T) {
	g := NewGraph()
	g.AddNode(&AssetNode{
		ID:       "dc-01",
		Hostname: "dc-01",
		Services: []string{"Domain Controller", "DNS", "LDAP"},
	})
	g.AddNode(&AssetNode{
		ID:       "ws-01",
		Hostname: "ws-01",
		Services: []string{"RDP"},
	})

	ClassifyTier0(g)

	dc := g.GetNode("dc-01")
	if dc.TierLevel != Tier0 {
		t.Errorf("dc-01 TierLevel = %q, want %q", dc.TierLevel, Tier0)
	}
	if dc.Criticality != "critical" {
		t.Errorf("dc-01 Criticality = %q, want %q", dc.Criticality, "critical")
	}

	ws := g.GetNode("ws-01")
	if ws.TierLevel != TierNone {
		t.Errorf("ws-01 TierLevel = %q, want %q", ws.TierLevel, TierNone)
	}
}

func TestClassifyTier0Hypervisor(t *testing.T) {
	g := NewGraph()
	g.AddNode(&AssetNode{
		ID:       "esxi-01",
		Hostname: "esxi-01",
		Tags:     []string{"ESXi", "production"},
	})

	ClassifyTier0(g)

	node := g.GetNode("esxi-01")
	if node.TierLevel != Tier0 {
		t.Errorf("esxi-01 TierLevel = %q, want %q", node.TierLevel, Tier0)
	}
}

func TestClassifyTier0Backup(t *testing.T) {
	g := NewGraph()
	g.AddNode(&AssetNode{
		ID:       "backup-01",
		Hostname: "backup-01",
		Services: []string{"Veeam Backup"},
	})

	ClassifyTier0(g)

	node := g.GetNode("backup-01")
	if node.TierLevel != Tier0 {
		t.Errorf("backup-01 TierLevel = %q, want %q", node.TierLevel, Tier0)
	}
}

func TestClassifyTier0PKI(t *testing.T) {
	g := NewGraph()
	g.AddNode(&AssetNode{
		ID:       "ca-01",
		Hostname: "ca-01",
		Services: []string{"Certificate Authority"},
	})

	ClassifyTier0(g)

	node := g.GetNode("ca-01")
	if node.TierLevel != Tier0 {
		t.Errorf("ca-01 TierLevel = %q, want %q", node.TierLevel, Tier0)
	}
}

func TestComputeTier0PosturePerfect(t *testing.T) {
	g := NewGraph()
	g.AddNode(&AssetNode{
		ID:        "dc-01",
		TierLevel: Tier0,
	})

	posture := ComputeTier0Posture(g, 1)
	if posture.Score != 100 {
		t.Errorf("ComputeTier0Posture().Score = %d, want 100", posture.Score)
	}
	if posture.AssetCount != 1 {
		t.Errorf("ComputeTier0Posture().AssetCount = %d, want 1", posture.AssetCount)
	}
}

func TestComputeTier0PostureExposed(t *testing.T) {
	g := NewGraph()
	g.AddNode(&AssetNode{
		ID:              "dc-01",
		TierLevel:       Tier0,
		InternetFacing:  true,
		Vulnerabilities: []string{"CVE-2021-34527"},
	})
	g.AddEdge(&AssetEdge{
		SourceID: "attacker",
		TargetID: "dc-01",
		EdgeType: EdgeCredential,
	})

	posture := ComputeTier0Posture(g, 1)
	if posture.Score >= 100 {
		t.Errorf("ComputeTier0Posture().Score = %d, want < 100", posture.Score)
	}
	if posture.ExposedCount != 1 {
		t.Errorf("ComputeTier0Posture().ExposedCount = %d, want 1", posture.ExposedCount)
	}
	if posture.VulnCount != 1 {
		t.Errorf("ComputeTier0Posture().VulnCount = %d, want 1", posture.VulnCount)
	}
	if posture.WeakAuthCount != 1 {
		t.Errorf("ComputeTier0Posture().WeakAuthCount = %d, want 1", posture.WeakAuthCount)
	}
	if len(posture.Recommendations) != 3 {
		t.Errorf("ComputeTier0Posture().Recommendations len = %d, want 3", len(posture.Recommendations))
	}
}

func TestComputeTier0PostureNoTier0(t *testing.T) {
	g := NewGraph()
	g.AddNode(&AssetNode{ID: "ws-01", TierLevel: TierNone})

	posture := ComputeTier0Posture(g, 1)
	if posture.Score != 100 {
		t.Errorf("ComputeTier0Posture() with no tier-0 = %d, want 100", posture.Score)
	}
	if posture.AssetCount != 0 {
		t.Errorf("ComputeTier0Posture().AssetCount = %d, want 0", posture.AssetCount)
	}
}
