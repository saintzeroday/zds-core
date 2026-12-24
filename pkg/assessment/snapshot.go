// Package assessment compares explicitly supplied normalized fixtures. It has no
// collector, remediation, storage, scheduling or network integration.
package assessment

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/saintzeroday/zds-core/chain"
	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/pkg/proof"
)

const (
	Version          = "zds-assessment-fixture-v1"
	MaxAssets        = 128
	MaxFindings      = 256
	MaxSnapshotBytes = 1 << 20
	MaxFieldBytes    = 8192
)

// Coverage is a caller assertion about this source's observation of one asset,
// including its finding set. Complete does not mean secure, healthy or remediated.
type Coverage struct {
	AssetID int64  `json:"asset_id"`
	Status  string `json:"status"` // complete, partial, missing
}

// Snapshot uses existing model types. Scope is the explicit stable asset-ID set
// expected from one source. Omitted coverage rows become missing, never complete.
// ObservedAt is caller-supplied Unix seconds, not an authenticated clock.
type Snapshot struct {
	Version    string          `json:"version"`
	TenantID   int64           `json:"tenant_id"`
	Source     string          `json:"source"`
	Provenance string          `json:"provenance"`
	ObservedAt int64           `json:"observed_at"`
	Scope      []int64         `json:"scope"`
	Coverage   []Coverage      `json:"coverage"`
	Assets     []model.Asset   `json:"assets"`
	Findings   []model.Finding `json:"findings"`
}

// Baseline validates, copies and canonicalizes an explicitly supplied fixture.
// It neither accepts a security baseline nor changes any Core finding state.
func Baseline(in Snapshot) (Snapshot, error) {
	fail := func() (Snapshot, error) { return Snapshot{}, errors.New("invalid assessment snapshot") }
	if in.Version != "" && in.Version != Version || in.TenantID <= 0 || !label(in.Source) || !label(in.Provenance) || in.ObservedAt <= 0 || in.ObservedAt > 253402300799 || len(in.Scope) == 0 || len(in.Scope) > MaxAssets || len(in.Coverage) > MaxAssets || len(in.Assets) > MaxAssets || len(in.Findings) > MaxFindings {
		return fail()
	}
	s := in
	s.Version = Version
	s.Scope = append([]int64{}, in.Scope...)
	sort.Slice(s.Scope, func(i, j int) bool { return s.Scope[i] < s.Scope[j] })
	scope := map[int64]bool{}
	for _, id := range s.Scope {
		if id <= 0 || scope[id] {
			return fail()
		}
		scope[id] = true
	}
	coverage := map[int64]string{}
	for _, c := range in.Coverage {
		if !scope[c.AssetID] || coverage[c.AssetID] != "" || (c.Status != "complete" && c.Status != "partial" && c.Status != "missing") {
			return fail()
		}
		coverage[c.AssetID] = c.Status
	}
	s.Coverage = []Coverage{}
	for _, id := range s.Scope {
		status := coverage[id]
		if status == "" {
			status = "missing"
		}
		coverage[id] = status
		s.Coverage = append(s.Coverage, Coverage{id, status})
	}
	s.Assets = append([]model.Asset{}, in.Assets...)
	assets := map[int64]bool{}
	textBudget := MaxSnapshotBytes
	for i := range s.Assets {
		a := &s.Assets[i]
		if a.TenantID != s.TenantID || !scope[a.ID] || assets[a.ID] || coverage[a.ID] == "missing" || !modelFields(a, &textBudget) {
			return fail()
		}
		assets[a.ID] = true
	}
	sort.Slice(s.Assets, func(i, j int) bool { return s.Assets[i].ID < s.Assets[j].ID })
	s.Findings = append([]model.Finding{}, in.Findings...)
	ids := map[int64]bool{}
	fingerprints := map[string]bool{}
	for i := range s.Findings {
		f := &s.Findings[i]
		if f.ID <= 0 || f.TenantID != s.TenantID || !assets[f.AssetID] || f.Scanner != s.Source || !hashOK(f.FingerprintHash) || ids[f.ID] || fingerprints[f.FingerprintHash] || !modelFields(f, &textBudget) || f.Port < 0 || f.Port > 65535 || f.CVSSBaseScore < 0 || f.CVSSBaseScore > 10 || f.CVSSv4Score < 0 || f.CVSSv4Score > 10 || f.EPSSScore < 0 || f.EPSSScore > 1 || f.EPSSPercentile < 0 || f.EPSSPercentile > 1 {
			return fail()
		}
		switch f.State {
		case model.StateOpen, model.StateInRemediation, model.StateRemediated, model.StateRiskAccepted, model.StateFalsePositive:
		default:
			return fail()
		}
		ids[f.ID] = true
		fingerprints[f.FingerprintHash] = true
	}
	sort.Slice(s.Findings, func(i, j int) bool { return s.Findings[i].FingerprintHash < s.Findings[j].FingerprintHash })
	b, err := json.Marshal(s)
	if err != nil || len(b) > MaxSnapshotBytes {
		return fail()
	}
	return s, nil
}

// SnapshotBytes is the canonical observation evidence, including all observation
// metadata. Timestamp/provenance changes change this commitment, not identities.
func SnapshotBytes(s Snapshot) ([]byte, error) {
	s, err := Baseline(s)
	if err != nil {
		return nil, err
	}
	return json.Marshal(s)
}
func SnapshotID(s Snapshot) (string, error) {
	b, err := SnapshotBytes(s)
	if err != nil {
		return "", err
	}
	return hash(b), nil
}

// SnapshotEvidence adapts exact snapshot bytes to the existing Proof contract.
// This creates evidence input only, never a receipt or a verification assertion.
func SnapshotEvidence(s Snapshot, findingID int64) (proof.EvidenceInput, error) {
	s, err := Baseline(s)
	if err != nil {
		return proof.EvidenceInput{}, err
	}
	b, _ := json.Marshal(s)
	for _, f := range s.Findings {
		if f.ID == findingID {
			binding, err := proof.BindFinding(f)
			if err != nil {
				return proof.EvidenceInput{}, err
			}
			e := proof.EvidenceInput{Data: b, Reference: proof.EvidenceRef{ID: "assessment:" + hash(b), Finding: binding, Digest: chain.Hash(b), Kind: proof.Transformation, Source: s.Source, Provenance: s.Provenance, CollectedAt: s.ObservedAt}}
			return e, proof.VerifyEvidence(e)
		}
	}
	return proof.EvidenceInput{}, errors.New("receipt finding absent from snapshot")
}

// Change describes observed differences only. Unknown means coverage is missing
// or partial; no_longer_observed is never remediation or a security verdict.
type Change struct {
	Kind        string `json:"kind"` // asset or finding
	AssetID     int64  `json:"asset_id"`
	Fingerprint string `json:"fingerprint,omitempty"`
	Status      string `json:"status"` // added, changed, unchanged, no_longer_observed, unknown
}
type CoverageGap struct {
	AssetID int64  `json:"asset_id"`
	Before  string `json:"before"`
	After   string `json:"after"`
}
type Drift struct {
	BaselineID      string        `json:"baseline_id"`
	SnapshotID      string        `json:"snapshot_id"`
	Changes         []Change      `json:"changes"`
	UnknownCoverage []CoverageGap `json:"unknown_coverage"`
}

// Compare requires identical tenant/source/asset scope and strictly later time.
// Findings cannot silently change their ID, fingerprint or asset binding.
func Compare(before, after Snapshot) (Drift, error) {
	a, err := Baseline(before)
	if err != nil {
		return Drift{}, err
	}
	b, err := Baseline(after)
	if err != nil {
		return Drift{}, err
	}
	if a.TenantID != b.TenantID || a.Source != b.Source || !reflect.DeepEqual(a.Scope, b.Scope) || b.ObservedAt <= a.ObservedAt {
		return Drift{}, errors.New("assessment scope or time mismatch")
	}
	d := Drift{Changes: []Change{}, UnknownCoverage: []CoverageGap{}}
	d.BaselineID, _ = SnapshotID(a)
	d.SnapshotID, _ = SnapshotID(b)
	ac := map[int64]string{}
	bc := map[int64]string{}
	for i, c := range a.Coverage {
		ac[c.AssetID] = c.Status
		bc[c.AssetID] = b.Coverage[i].Status
		if c.Status != "complete" || b.Coverage[i].Status != "complete" {
			d.UnknownCoverage = append(d.UnknownCoverage, CoverageGap{c.AssetID, c.Status, b.Coverage[i].Status})
		}
	}
	// Values are normalized for content comparison only; original snapshot bytes
	// and Proof Finding digests retain every timestamp and original field.
	am, bm := map[string][]byte{}, map[string][]byte{}
	info := map[string]Change{}
	collect := func(s Snapshot, dest map[string][]byte) {
		for _, a := range s.Assets {
			key := fmt.Sprintf("asset:%020d", a.ID)
			info[key] = Change{Kind: "asset", AssetID: a.ID}
			a.FirstSeen = time.Time{}
			a.LastSeen = time.Time{}
			a.AgentLastHeartbeat = time.Time{}
			a.LastAuthenticatedScan = time.Time{}
			dest[key], _ = json.Marshal(a)
		}
		for _, f := range s.Findings {
			key := "finding:" + f.FingerprintHash
			info[key] = Change{Kind: "finding", AssetID: f.AssetID, Fingerprint: f.FingerprintHash}
			f.DiscoveredAt = time.Time{}
			f.UpdatedAt = time.Time{}
			dest[key], _ = json.Marshal(f)
		}
	}
	oldIDs := map[int64]model.Finding{}
	oldFP := map[string]model.Finding{}
	for _, f := range a.Findings {
		oldIDs[f.ID] = f
		oldFP[f.FingerprintHash] = f
	}
	for _, f := range b.Findings {
		if p, ok := oldIDs[f.ID]; ok && (p.AssetID != f.AssetID || p.FingerprintHash != f.FingerprintHash) {
			return Drift{}, errors.New("finding identity conflict")
		}
		if p, ok := oldFP[f.FingerprintHash]; ok && (p.ID != f.ID || p.AssetID != f.AssetID) {
			return Drift{}, errors.New("finding identity conflict")
		}
	}
	collect(a, am)
	collect(b, bm)
	keys := make([]string, 0, len(info))
	for k := range info {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		c := info[k]
		old, was := am[k]
		now, is := bm[k]
		switch {
		case was && is:
			c.Status = "changed"
			if bytes.Equal(old, now) {
				c.Status = "unchanged"
			}
		case is:
			c.Status = "added"
			if ac[c.AssetID] != "complete" {
				c.Status = "unknown"
			}
		default:
			c.Status = "no_longer_observed"
			if bc[c.AssetID] != "complete" {
				c.Status = "unknown"
			}
		}
		d.Changes = append(d.Changes, c)
	}
	return d, nil
}

func label(s string) bool {
	if len(s) == 0 || len(s) > 256 || !utf8.ValidString(s) || strings.TrimSpace(s) != s {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}
func hash(b []byte) string { h := chain.Hash(b); return hex.EncodeToString(h[:]) }
func hashOK(s string) bool {
	if len(s) != 64 {
		return false
	}
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == 32 && hex.EncodeToString(b) == s
}

// Validate text before JSON can replace invalid UTF-8; cap each field before
// marshaling. Model time fields are canonical UTC and finite scores are required.
func modelFields(p any, budget *int) bool {
	v := reflect.ValueOf(p).Elem()
	for i := 0; i < v.NumField(); i++ {
		f := v.Field(i)
		switch f.Kind() {
		case reflect.String:
			*budget -= len(f.String())
			if *budget < 0 {
				return false
			}
			if len(f.String()) > MaxFieldBytes || !utf8.ValidString(f.String()) {
				return false
			}
		case reflect.Float64:
			if math.IsNaN(f.Float()) || math.IsInf(f.Float(), 0) {
				return false
			}
		case reflect.Struct:
			if t, ok := f.Interface().(time.Time); ok {
				t = t.UTC()
				if !t.IsZero() && (t.Year() < 1970 || t.Year() > 9999) {
					return false
				}
				f.Set(reflect.ValueOf(t.UTC()))
			}
		}
	}
	return true
}
