package cmd

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"github.com/saintzeroday/zds-core/chain"
	"github.com/saintzeroday/zds-core/datasec"
	"github.com/saintzeroday/zds-core/pkg/assessment"
	"github.com/saintzeroday/zds-core/pkg/operator"
	"github.com/saintzeroday/zds-core/pkg/proof"
	"github.com/saintzeroday/zds-core/store"
)

type stagingExport struct {
	Version      string                             `json:"version"`
	GraphSHA     string                             `json:"graph_sha256"`
	Observations []stagingObservation               `json:"observations"`
	Remediations []*operator.LocalRemediationBundle `json:"remediations"`
}
type stagingPins struct {
	SHA256          string               `json:"sha256"`
	GraphSHA        string               `json:"graph_sha256"`
	ObservationKeys [][]byte             `json:"observation_keys"`
	Remediations    []proof.Expectations `json:"remediations"`
}

// stagingTrust is written by the trusted runtime when it creates evidence,
// never reconstructed from submitted evidence during export. It remains local
// operator state; same-account filesystem access is not an authentication wall.
type stagingTrust struct {
	GraphSHA     string                        `json:"graph_sha256"`
	Artifacts    map[string]string             `json:"artifacts"`
	SigningKeys  map[string][]byte             `json:"signing_keys"`
	Remediations map[string]proof.Expectations `json:"remediations"`
	Governance   map[string]datasec.DataRecord `json:"governance,omitempty"`
}

func stagingHash(raw []byte) string { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }
func stagingHashValid(s string) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == 32 && hex.EncodeToString(b) == s
}

func stagingArtifactNameValid(name string) bool {
	if !strings.HasSuffix(name, ".json") {
		return false
	}
	return stagingHashValid(strings.TrimPrefix(strings.TrimSuffix(name, ".json"), "obs-"))
}

func loadStagingTrust(root, graph string) (stagingTrust, error) {
	var trust stagingTrust
	raw, e := stagingPrivate(filepath.Join(root, "trust.json"), 1<<20)
	if e != nil || stagingStrict(raw, &trust) != nil || trust.GraphSHA != graph || !stagingHashValid(graph) || trust.Artifacts == nil || trust.SigningKeys == nil || trust.Remediations == nil || len(trust.Artifacts) > 4096 {
		return trust, stagingDenied()
	}
	if len(trust.Artifacts) != len(trust.SigningKeys) {
		return trust, stagingDenied()
	}
	for name, h := range trust.Artifacts {
		if !stagingArtifactNameValid(name) || !stagingHashValid(h) || len(trust.SigningKeys[name]) != ed25519.PublicKeySize {
			return trust, stagingDenied()
		}
		_, remediation := trust.Remediations[name]
		if strings.HasPrefix(name, "obs-") == remediation {
			return trust, stagingDenied()
		}
	}
	for name, expect := range trust.Remediations {
		if _, ok := trust.Artifacts[name]; !ok || !bytes.Equal(expect.SigningKey, trust.SigningKeys[name]) || expect.Finding.TenantID != 1 {
			return trust, stagingDenied()
		}
	}
	return trust, nil
}

// Caller holds the runtime operation lock and passes only fresh host-produced
// bytes/results. Registration never widens a previously pinned signer or policy.
func (s *stagingRuntime) trustArtifact(name string, raw, key []byte, expect *proof.Expectations) error {
	trust, e := loadStagingTrust(s.root, s.cfg.GraphSHA)
	if e != nil || len(key) != ed25519.PublicKeySize || len(raw) == 0 || len(raw) > 4<<20 || !stagingArtifactNameValid(name) {
		return stagingDenied()
	}
	var portable *chain.PortableProof
	if strings.HasPrefix(name, "obs-") {
		var o stagingObservation
		if expect != nil || stagingStrict(raw, &o) != nil || verifyStagingObservation(o, key) != nil {
			return stagingDenied()
		}
		id, e := assessment.SnapshotID(o.Snapshot)
		if e != nil || name != "obs-"+id+".json" {
			return stagingDenied()
		}
		portable = o.Receipt
	} else {
		var b operator.LocalRemediationBundle
		if expect == nil || !bytes.Equal(expect.SigningKey, key) || stagingStrict(raw, &b) != nil || verifyStagingRemediation(&b, *expect, s.cfg.GraphSHA) != nil {
			return stagingDenied()
		}
		var req store.SyntheticRequest
		if stagingStrict(b.Proposal, &req) != nil || name != stagingHash([]byte(req.Task.TaskID))+".json" {
			return stagingDenied()
		}
		portable = &b.Receipt.Anchor
	}
	// SaintChain rotates signing keys per block. Pin the individual block's key
	// only after matching the complete proof against the verified live ledger.
	exporter, ok := s.anchor.(chain.ProofExporter)
	if !ok || !exporter.Enabled() || portable == nil || len(portable.Block.Entries) != 1 {
		return stagingDenied()
	}
	valid, _, e := exporter.Verify()
	if e != nil || !valid {
		return stagingDenied()
	}
	actual, e := exporter.ExportProof(portable.Block.Entries[0].RecordID)
	if e != nil || !reflect.DeepEqual(actual, portable) || !bytes.Equal(actual.Block.SignerPubKey[:], key) {
		return stagingDenied()
	}
	h := stagingHash(raw)
	if old, exists := trust.Artifacts[name]; exists {
		oldExpect, hadExpect := trust.Remediations[name]
		if old != h || !bytes.Equal(trust.SigningKeys[name], key) || (expect != nil) != hadExpect || expect != nil && !reflect.DeepEqual(oldExpect, *expect) {
			return stagingDenied()
		}
		return nil
	}
	if len(trust.Artifacts) >= 4096 {
		return stagingDenied()
	}
	trust.SigningKeys[name] = bytes.Clone(key)
	trust.Artifacts[name] = h
	if s.cfg.Hardening != nil {
		record, err := datasec.Govern(1, "evidence", raw, time.Now())
		if err != nil {
			return err
		}
		if trust.Governance == nil {
			trust.Governance = map[string]datasec.DataRecord{}
		}
		trust.Governance[name] = record
	}
	if expect != nil {
		trust.Remediations[name] = *expect
	}
	return stagingWrite(filepath.Join(s.root, "trust.json"), trust)
}

func prepareStagingExport(root string, cfg stagingConfig, allowEmpty bool) ([]byte, stagingPins, error) {
	out := stagingExport{Version: "staging-export-v1", GraphSHA: cfg.GraphSHA}
	pins := stagingPins{GraphSHA: cfg.GraphSHA}
	if cfg.Hardening != nil {
		if _, err := os.Lstat(filepath.Join(root, "custody.pending")); !os.IsNotExist(err) {
			return nil, pins, stagingDenied()
		}
	}
	trust, e := loadStagingTrust(root, cfg.GraphSHA)
	if e != nil || (!allowEmpty && len(trust.Artifacts) == 0) {
		return nil, pins, stagingDenied()
	}
	entries, e := os.ReadDir(filepath.Join(root, "evidence"))
	if e != nil {
		return nil, pins, e
	}
	if len(entries) != len(trust.Artifacts) {
		return nil, pins, stagingDenied()
	}
	total := 0
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			return nil, pins, stagingDenied()
		}
		raw, e := stagingPrivate(filepath.Join(root, "evidence", entry.Name()), 4<<20)
		if e != nil {
			return nil, pins, e
		}
		total += len(raw)
		if total > 32<<20 {
			return nil, pins, stagingDenied()
		}
		if expected, ok := trust.Artifacts[entry.Name()]; !ok || expected != stagingHash(raw) {
			return nil, pins, stagingDenied()
		}
		if cfg.Hardening != nil {
			record, ok := trust.Governance[entry.Name()]
			if !ok || record.SHA256 != stagingHash(raw) || record.Permit(1, "export", time.Now()) != nil {
				return nil, pins, stagingDenied()
			}
		}
		if strings.HasPrefix(entry.Name(), "obs-") {
			var o stagingObservation
			if stagingStrict(raw, &o) != nil || o.Receipt == nil {
				return nil, pins, stagingDenied()
			}
			out.Observations = append(out.Observations, o)
			id, e := assessment.SnapshotID(o.Snapshot)
			if e != nil || entry.Name() != "obs-"+id+".json" {
				return nil, pins, stagingDenied()
			}
			pins.ObservationKeys = append(pins.ObservationKeys, bytes.Clone(trust.SigningKeys[entry.Name()]))
		} else {
			var b operator.LocalRemediationBundle
			if stagingStrict(raw, &b) != nil {
				return nil, pins, stagingDenied()
			}
			out.Remediations = append(out.Remediations, &b)
			expect, ok := trust.Remediations[entry.Name()]
			if !ok {
				return nil, pins, stagingDenied()
			}
			pins.Remediations = append(pins.Remediations, expect)
		}
	}
	raw, e := json.Marshal(out)
	if e != nil {
		return nil, pins, e
	}
	sum := sha256.Sum256(raw)
	pins.SHA256 = hex.EncodeToString(sum[:])
	pb, _ := json.Marshal(pins)
	if e = verifyStagingExport(raw, pb); e != nil && !(allowEmpty && len(trust.Artifacts) == 0) {
		return nil, pins, e
	}
	return raw, pins, nil
}

func exportStaging(root string, cfg stagingConfig) error {
	raw, pins, e := prepareStagingExport(root, cfg, false)
	if e != nil {
		return e
	}
	if e = stagingWriteBytes(filepath.Join(root, "export.json"), raw); e != nil {
		return e
	}
	return stagingWrite(filepath.Join(root, "trusted-pins.json"), pins)
}
func verifyStagingExport(raw, pinBytes []byte) error {
	var out stagingExport
	var pins stagingPins
	if len(raw) > 32<<20 || len(pinBytes) > 1<<20 || stagingStrict(raw, &out) != nil || stagingStrict(pinBytes, &pins) != nil {
		return stagingDenied()
	}
	canonical, e := json.Marshal(out)
	if e != nil {
		return e
	}
	sum := sha256.Sum256(canonical)
	if out.Version != "staging-export-v1" || pins.SHA256 != hex.EncodeToString(sum[:]) || out.GraphSHA != pins.GraphSHA || len(out.Observations) == 0 || len(out.Observations) != len(pins.ObservationKeys) || len(out.Remediations) != len(pins.Remediations) {
		return stagingDenied()
	}
	if !stagingHashValid(out.GraphSHA) || verifyStagingPredecessors(out.Observations) != nil {
		return stagingDenied()
	}
	for i, o := range out.Observations {
		if e := verifyStagingObservation(o, pins.ObservationKeys[i]); e != nil {
			return e
		}
	}
	for i, b := range out.Remediations {
		if e = verifyStagingRemediation(b, pins.Remediations[i], out.GraphSHA); e != nil {
			return e
		}
	}
	return nil
}

func verifyStagingObservation(o stagingObservation, key []byte) error {
	if o.Receipt == nil || len(key) != ed25519.PublicKeySize || o.DataSHA != stagingHash(o.Data) || !strings.Contains(o.Snapshot.Provenance, o.DataSHA) || o.Snapshot.TenantID != 1 {
		return stagingDenied()
	}
	current := o.Snapshot
	id, e := assessment.SnapshotID(current)
	if e != nil {
		return e
	}
	base := current
	var next *assessment.Snapshot
	if o.Previous != nil {
		base = *o.Previous
		next = &current
	}
	bid, e := assessment.SnapshotID(base)
	if e != nil {
		return e
	}
	raw, e := assessment.ObservationBytes(base, next)
	if e != nil {
		return e
	}
	return assessment.VerifyObservationProof(raw, o.Receipt, assessment.Expectations{TenantID: 1, Source: current.Source, BaselineID: bid, SnapshotID: id}, key)
}

func verifyStagingRemediation(b *operator.LocalRemediationBundle, expect proof.Expectations, graph string) error {
	if b == nil || !stagingHashValid(graph) || expect.Finding.TenantID != 1 || !reflect.DeepEqual(b.Expectations, expect) {
		return stagingDenied()
	}
	if !stagingProposalMatchesGraph(b.Proposal, graph) {
		return stagingDenied()
	}
	return operator.VerifyLocalRemediationBundle(b, expect)
}

func stagingProposalMatchesGraph(raw []byte, graph string) bool {
	var req store.SyntheticRequest
	return stagingHashValid(graph) && stagingStrict(raw, &req) == nil && req.Task.Prompt == "graph-admission-sha256:"+graph
}

// Every embedded predecessor must be an independently retained observation in
// this export. A source has exactly one baseline and a single complete chain.
func verifyStagingPredecessors(observations []stagingObservation) error {
	byID := map[string]stagingObservation{}
	baselines := map[string]int{}
	children := map[string]int{}
	for _, o := range observations {
		id, e := assessment.SnapshotID(o.Snapshot)
		if e != nil {
			return e
		}
		if _, exists := byID[id]; exists {
			return stagingDenied()
		}
		byID[id] = o
		if o.Previous == nil {
			baselines[o.Snapshot.Source]++
		}
	}
	for _, o := range observations {
		if baselines[o.Snapshot.Source] != 1 {
			return stagingDenied()
		}
		if o.Previous == nil {
			continue
		}
		id, e := assessment.SnapshotID(*o.Previous)
		if e != nil {
			return e
		}
		previous, exists := byID[id]
		if !exists || previous.Snapshot.Source != o.Snapshot.Source || previous.Snapshot.TenantID != o.Snapshot.TenantID || previous.Snapshot.ObservedAt >= o.Snapshot.ObservedAt {
			return stagingDenied()
		}
		want, e := assessment.SnapshotBytes(previous.Snapshot)
		if e != nil {
			return e
		}
		got, e := assessment.SnapshotBytes(*o.Previous)
		if e != nil || !bytes.Equal(want, got) {
			return stagingDenied()
		}
		children[id]++
		if children[id] > 1 {
			return stagingDenied()
		}
	}
	return nil
}
