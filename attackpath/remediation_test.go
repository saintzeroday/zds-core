package attackpath

import "testing"

func TestComputePathRemediations(t *testing.T) {
	path := &AttackPath{
		Steps: []AttackStep{
			{AssetID: "a"},
			{AssetID: "b"},
			{AssetID: "c"},
		},
	}

	edges := []*AssetEdge{
		{SourceID: "a", TargetID: "b", EdgeType: EdgeCredential},
		{SourceID: "b", TargetID: "c", EdgeType: EdgeLateral},
		{SourceID: "x", TargetID: "y", EdgeType: EdgeNetwork}, // not in path
	}

	got := ComputePathRemediations(path, edges)
	if len(got) != 2 {
		t.Fatalf("ComputePathRemediations() len = %d, want 2", len(got))
	}

	// verify credential remediation
	foundCred := false
	foundLateral := false
	for _, r := range got {
		if r.Action == "rotate credentials" {
			foundCred = true
		}
		if r.Action == "restrict lateral movement" {
			foundLateral = true
		}
	}
	if !foundCred {
		t.Error("expected credential remediation not found")
	}
	if !foundLateral {
		t.Error("expected lateral movement remediation not found")
	}
}

func TestComputePathRemediationsNilPath(t *testing.T) {
	got := ComputePathRemediations(nil, nil)
	if got != nil {
		t.Errorf("ComputePathRemediations(nil) = %v, want nil", got)
	}
}

func TestComputePathRemediationsSingleStep(t *testing.T) {
	path := &AttackPath{
		Steps: []AttackStep{{AssetID: "a"}},
	}
	got := ComputePathRemediations(path, nil)
	if got != nil {
		t.Errorf("ComputePathRemediations(single step) = %v, want nil", got)
	}
}

func TestComputePathRemediationsDedup(t *testing.T) {
	path := &AttackPath{
		Steps: []AttackStep{
			{AssetID: "a"},
			{AssetID: "b"},
		},
	}
	edges := []*AssetEdge{
		{SourceID: "a", TargetID: "b", EdgeType: EdgeNetwork},
		{SourceID: "a", TargetID: "b", EdgeType: EdgeNetwork}, // duplicate
	}
	got := ComputePathRemediations(path, edges)
	if len(got) != 1 {
		t.Errorf("ComputePathRemediations() with duplicates len = %d, want 1", len(got))
	}
}

func TestAllEdgeTypesHaveRemediations(t *testing.T) {
	edgeTypes := []EdgeType{
		EdgeNetwork, EdgeCredential, EdgeTrust, EdgeLateral,
		EdgeCanAuth, EdgeCanEscalate, EdgeCanDumpCreds, EdgeCanAdmin, EdgeMemberOf,
	}

	for _, et := range edgeTypes {
		t.Run(string(et), func(t *testing.T) {
			if _, ok := edgeRemediationMap[et]; !ok {
				t.Errorf("edge type %q has no remediation mapping", et)
			}
		})
	}
}
