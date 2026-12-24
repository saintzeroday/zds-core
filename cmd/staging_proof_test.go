package cmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/saintzeroday/zds-core/chain"
	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/pkg/assessment"
	"github.com/saintzeroday/zds-core/pkg/proof"
	"github.com/saintzeroday/zds-core/store"
)

func stagingProofRuntime(t *testing.T) (*stagingRuntime, chain.Anchor) {
	t.Helper()
	root := t.TempDir()
	if e := os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.Mkdir(filepath.Join(root, "evidence"), 0700); e != nil {
		t.Fatal(e)
	}
	s := &stagingRuntime{root: root, cfg: stagingConfig{GraphSHA: strings.Repeat("a", 64)}}
	if e := stagingWrite(filepath.Join(root, "trust.json"), stagingTrust{GraphSHA: s.cfg.GraphSHA, Artifacts: map[string]string{}, SigningKeys: map[string][]byte{}, Remediations: map[string]proof.Expectations{}}); e != nil {
		t.Fatal(e)
	}
	a, e := chain.Open(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	s.anchor = a
	t.Cleanup(func() {
		if e := a.(interface{ Close() error }).Close(); e != nil {
			t.Error(e)
		}
	})
	return s, a
}

func stagingProofObservation(t *testing.T, a chain.Anchor, at int64, previous *assessment.Snapshot) stagingObservation {
	t.Helper()
	data := []byte(`{"synthetic":true}`)
	snap, e := assessment.Baseline(assessment.Snapshot{TenantID: 1, Source: "staging-nmap", Provenance: "synthetic sanitized sha256:" + stagingHash(data), ObservedAt: at, Scope: []int64{1}, Coverage: []assessment.Coverage{{AssetID: 1, Status: "partial"}}, Assets: []model.Asset{{ID: 1, TenantID: 1, IPAddress: "192.0.2.10"}}})
	if e != nil {
		t.Fatal(e)
	}
	id, e := assessment.SnapshotID(snap)
	if e != nil {
		t.Fatal(e)
	}
	base := snap
	var current *assessment.Snapshot
	if previous != nil {
		base = *previous
		current = &snap
	}
	bid, e := assessment.SnapshotID(base)
	if e != nil {
		t.Fatal(e)
	}
	raw, e := assessment.ObservationBytes(base, current)
	if e != nil {
		t.Fatal(e)
	}
	r, e := assessment.AnchorObservation(raw, assessment.Expectations{TenantID: 1, Source: snap.Source, BaselineID: bid, SnapshotID: id}, a)
	if e != nil {
		t.Fatal(e)
	}
	return stagingObservation{Snapshot: snap, Previous: previous, Data: data, DataSHA: stagingHash(data), Receipt: r}
}

func retainStagingProof(t *testing.T, s *stagingRuntime, o stagingObservation) string {
	t.Helper()
	id, e := assessment.SnapshotID(o.Snapshot)
	if e != nil {
		t.Fatal(e)
	}
	name := "obs-" + id + ".json"
	raw, e := json.Marshal(o)
	if e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(s.root, "evidence", name), raw, 0600); e != nil {
		t.Fatal(e)
	}
	if e := s.trustArtifact(name, raw, o.Receipt.Block.SignerPubKey[:], nil); e != nil {
		t.Fatal(e)
	}
	return name
}

func stagingProofPortable(t *testing.T, graph string, observations []stagingObservation) ([]byte, []byte) {
	t.Helper()
	out := stagingExport{Version: "staging-export-v1", GraphSHA: graph, Observations: observations}
	raw, e := json.Marshal(out)
	if e != nil {
		t.Fatal(e)
	}
	pins := stagingPins{SHA256: stagingHash(raw), GraphSHA: graph}
	for _, o := range observations {
		pins.ObservationKeys = append(pins.ObservationKeys, bytes.Clone(o.Receipt.Block.SignerPubKey[:]))
	}
	pb, e := json.Marshal(pins)
	if e != nil {
		t.Fatal(e)
	}
	return raw, pb
}

func TestStagingProofTrustCreationAndOfflineVerification(t *testing.T) {
	s, a := stagingProofRuntime(t)
	base := stagingProofObservation(t, a, 100, nil)
	name := retainStagingProof(t, s, base)
	raw, e := os.ReadFile(filepath.Join(s.root, "evidence", name))
	if e != nil {
		t.Fatal(e)
	}
	if e := s.trustArtifact(name, raw, base.Receipt.Block.SignerPubKey[:], nil); e != nil {
		t.Fatal("same immutable event retry denied", e)
	}
	current := stagingProofObservation(t, a, 101, &base.Snapshot)
	retainStagingProof(t, s, current)
	if bytes.Equal(base.Receipt.Block.SignerPubKey[:], current.Receipt.Block.SignerPubKey[:]) {
		t.Fatal("rotation fixture did not rotate block signing key")
	}
	if e := exportStaging(s.root, s.cfg); e != nil {
		t.Fatal(e)
	}
	artifact, e := os.ReadFile(filepath.Join(s.root, "export.json"))
	if e != nil {
		t.Fatal(e)
	}
	pins, e := os.ReadFile(filepath.Join(s.root, "trusted-pins.json"))
	if e != nil {
		t.Fatal(e)
	}
	// The verifier receives only exported bytes and independently retained pins.
	if e := verifyStagingExport(artifact, pins); e != nil {
		t.Fatal(e)
	}
	var altered stagingExport
	if e := json.Unmarshal(artifact, &altered); e != nil {
		t.Fatal(e)
	}
	altered.Observations[0].Data = []byte("altered")
	bad, _ := json.Marshal(altered)
	if verifyStagingExport(bad, pins) == nil {
		t.Fatal("altered artifact accepted")
	}
	var wrong stagingPins
	if e := json.Unmarshal(pins, &wrong); e != nil {
		t.Fatal(e)
	}
	wrong.ObservationKeys[0] = make([]byte, 32)
	badPins, _ := json.Marshal(wrong)
	if verifyStagingExport(artifact, badPins) == nil {
		t.Fatal("untrusted signing key accepted")
	}
}

func TestStagingProofExportRejectsPersistedSubstitution(t *testing.T) {
	for _, name := range []string{"altered", "deleted", "unexpected", "foreign_valid_receipt", "missing_trust", "wrong_manifest_key", "wrong_graph", "public_manifest"} {
		t.Run(name, func(t *testing.T) {
			s, a := stagingProofRuntime(t)
			o := stagingProofObservation(t, a, 100, nil)
			file := retainStagingProof(t, s, o)
			path := filepath.Join(s.root, "evidence", file)
			switch name {
			case "altered":
				if e := os.WriteFile(path, []byte("{}"), 0600); e != nil {
					t.Fatal(e)
				}
			case "deleted":
				if e := os.Remove(path); e != nil {
					t.Fatal(e)
				}
			case "unexpected":
				if e := os.WriteFile(filepath.Join(s.root, "evidence", strings.Repeat("b", 64)+".json"), []byte("{}"), 0600); e != nil {
					t.Fatal(e)
				}
			case "foreign_valid_receipt":
				_, foreign := stagingProofRuntime(t)
				forged := stagingProofObservation(t, foreign, 100, nil)
				if verifyStagingObservation(forged, forged.Receipt.Block.SignerPubKey[:]) != nil {
					t.Fatal("invalid attack fixture")
				}
				raw, _ := json.Marshal(forged)
				if e := os.WriteFile(path, raw, 0600); e != nil {
					t.Fatal(e)
				}
			case "missing_trust":
				if e := os.Remove(filepath.Join(s.root, "trust.json")); e != nil {
					t.Fatal(e)
				}
			case "wrong_manifest_key":
				trust, e := loadStagingTrust(s.root, s.cfg.GraphSHA)
				if e != nil {
					t.Fatal(e)
				}
				trust.SigningKeys[file] = make([]byte, 32)
				if e := stagingWrite(filepath.Join(s.root, "trust.json"), trust); e != nil {
					t.Fatal(e)
				}
			case "wrong_graph":
				s.cfg.GraphSHA = strings.Repeat("b", 64)
			case "public_manifest":
				if e := os.Chmod(filepath.Join(s.root, "trust.json"), 0644); e != nil {
					t.Fatal(e)
				}
			}
			if exportStaging(s.root, s.cfg) == nil {
				t.Fatal("untrusted persisted evidence accepted")
			}
		})
	}
}

func TestStagingProofTrustCannotRepin(t *testing.T) {
	s, a := stagingProofRuntime(t)
	o := stagingProofObservation(t, a, 100, nil)
	name := retainStagingProof(t, s, o)
	raw, _ := json.Marshal(o)
	for _, tc := range []struct {
		name      string
		artifact  string
		data, key []byte
	}{
		{"wrong_key", name, raw, make([]byte, 32)},
		{"changed_bytes", name, append(bytes.Clone(raw), ' '), o.Receipt.Block.SignerPubKey[:]},
		{"wrong_name", "obs-" + strings.Repeat("b", 64) + ".json", raw, o.Receipt.Block.SignerPubKey[:]},
		{"path_escape", "../" + name, raw, o.Receipt.Block.SignerPubKey[:]},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if s.trustArtifact(tc.artifact, tc.data, tc.key, nil) == nil {
				t.Fatal("trust replacement accepted")
			}
		})
	}
	_, foreign := stagingProofRuntime(t)
	forged := stagingProofObservation(t, foreign, 102, nil)
	id, e := assessment.SnapshotID(forged.Snapshot)
	if e != nil {
		t.Fatal(e)
	}
	forgedRaw, e := json.Marshal(forged)
	if e != nil {
		t.Fatal(e)
	}
	if e := verifyStagingObservation(forged, forged.Receipt.Block.SignerPubKey[:]); e != nil {
		t.Fatal("invalid attack fixture", e)
	}
	if s.trustArtifact("obs-"+id+".json", forgedRaw, forged.Receipt.Block.SignerPubKey[:], nil) == nil {
		t.Fatal("foreign ledger evidence accepted as fresh local event")
	}
}

func TestStagingProofPredecessorClosure(t *testing.T) {
	s, a := stagingProofRuntime(t)
	base := stagingProofObservation(t, a, 100, nil)
	current := stagingProofObservation(t, a, 101, &base.Snapshot)
	branch := stagingProofObservation(t, a, 102, &base.Snapshot)
	otherBase := stagingProofObservation(t, a, 99, nil)
	mismatch := stagingProofObservation(t, a, 103, &otherBase.Snapshot)
	for _, tc := range []struct {
		name         string
		observations []stagingObservation
		valid        bool
	}{
		{"complete", []stagingObservation{current, base}, true},
		{"missing_predecessor", []stagingObservation{current}, false},
		{"mismatched_predecessor", []stagingObservation{base, mismatch}, false},
		{"duplicate_observation", []stagingObservation{base, base, current}, false},
		{"branching", []stagingObservation{base, current, branch}, false},
		{"multiple_baselines", []stagingObservation{base, otherBase}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, pins := stagingProofPortable(t, s.cfg.GraphSHA, tc.observations)
			e := verifyStagingExport(raw, pins)
			if (e == nil) != tc.valid {
				t.Fatalf("valid=%v error=%v", tc.valid, e)
			}
		})
	}
}

func TestStagingProofGraphBinding(t *testing.T) {
	graph := strings.Repeat("a", 64)
	req := store.SyntheticRequest{}
	req.Task.Prompt = "graph-admission-sha256:" + graph
	raw, _ := json.Marshal(req)
	if !stagingProposalMatchesGraph(raw, graph) {
		t.Fatal("valid graph binding denied")
	}
	for _, wrong := range []string{"", strings.Repeat("b", 64), strings.Repeat("A", 64)} {
		if stagingProposalMatchesGraph(raw, wrong) {
			t.Fatal("wrong graph binding accepted")
		}
	}
	req.Task.Prompt = "unrelated"
	raw, _ = json.Marshal(req)
	if stagingProposalMatchesGraph(raw, graph) {
		t.Fatal("unbound proposal accepted")
	}
	s, a := stagingProofRuntime(t)
	o := stagingProofObservation(t, a, 100, nil)
	artifact, pins := stagingProofPortable(t, graph, []stagingObservation{o})
	var out stagingExport
	if e := json.Unmarshal(artifact, &out); e != nil {
		t.Fatal(e)
	}
	out.GraphSHA = strings.Repeat("b", 64)
	changed, _ := json.Marshal(out)
	var trusted stagingPins
	if e := json.Unmarshal(pins, &trusted); e != nil {
		t.Fatal(e)
	}
	trusted.SHA256 = stagingHash(changed)
	pins, _ = json.Marshal(trusted)
	if verifyStagingExport(changed, pins) == nil {
		t.Fatal("graph mismatch with separately trusted scope accepted")
	}
	_ = s
}
