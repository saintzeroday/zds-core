package networkassurance

import (
	"encoding/json"
	"errors"
	"sort"
	"time"

	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/pkg/assessment"
)

// SnapshotReport binds original exported bytes to host-owned identities. Report
// labels never select tenant, asset or finding IDs. The caller owns these pins.
type SnapshotReport struct {
	AssetID    int64   `json:"asset_id"`
	SHA256     string  `json:"sha256"`
	Data       []byte  `json:"data"`
	FindingIDs []int64 `json:"finding_ids"`
}

// Snapshot normalizes only this importer. Complete coverage means the supplied
// report inventory, NOT device discovery or complete security assessment. An
// omitted asset means no report was selected for it, never device removal.
// All checks (including pass/unknown and service-scoped assertions) remain in
// Asset.Tags as a canonical report-content hash; only failing checks become Findings.
func Snapshot(tenant int64, scope []int64, observed int64, reports []SnapshotReport) (assessment.Snapshot, error) {
	s := assessment.Snapshot{TenantID: tenant, Source: Source, ObservedAt: observed, Scope: scope}
	if len(reports) > assessment.MaxAssets {
		return s, errors.New("too many report assets")
	}
	allowed := map[int64]bool{}
	for _, id := range scope {
		allowed[id] = true
		s.Coverage = append(s.Coverage, assessment.Coverage{AssetID: id, Status: "complete"})
	}
	reports = append([]SnapshotReport(nil), reports...)
	sort.Slice(reports, func(i, j int) bool { return reports[i].AssetID < reports[j].AssetID })
	seen := map[int64]bool{}
	commitments := [][2]string{}
	for _, input := range reports {
		if !allowed[input.AssetID] || seen[input.AssetID] || Hash(input.Data) != input.SHA256 {
			return s, errors.New("invalid report scope or hash")
		}
		seen[input.AssetID] = true
		r, err := Parse(input.Data)
		if err != nil {
			return s, err
		}
		if r.Coverage.NotAssessed > 0 || len(r.Coverage.UnassessedLines) > 0 || r.Coverage.RecognizedLines < r.Coverage.InputLines {
			for i := range s.Coverage {
				if s.Coverage[i].AssetID == input.AssetID {
					s.Coverage[i].Status = "partial"
				}
			}
		}
		fs := Findings(r, tenant, input.AssetID)
		if len(fs) != len(input.FindingIDs) {
			return s, errors.New("finding identity count mismatch")
		}
		for i := range fs {
			fs[i].ID = input.FindingIDs[i]
			fs[i].DiscoveredAt = r.GeneratedAt.UTC()
			fs[i].UpdatedAt = time.Time{}
		}
		s.Findings = append(s.Findings, fs...)
		// Check order and untrusted source fingerprints are not identity. Preserve
		// their exact original bytes separately through the report commitment.
		checks := append([]Check(nil), r.Checks...)
		sort.Slice(checks, func(i, j int) bool {
			if checks[i].ID == checks[j].ID {
				return checks[i].Scope < checks[j].Scope
			}
			return checks[i].ID < checks[j].ID
		})
		for i := range checks {
			checks[i].Fingerprint = ""
		}
		content, err := json.Marshal(struct {
			Checks      []Check  `json:"checks"`
			Coverage    Coverage `json:"coverage"`
			Limitations []string `json:"limitations"`
		}{checks, r.Coverage, r.Limitations})
		if err != nil {
			return s, err
		}
		s.Assets = append(s.Assets, model.Asset{ID: input.AssetID, TenantID: tenant, Context: "configuration-report", AssetType: "network", OSFamily: r.Platform, OSVersion: r.DeviceVersion, Tags: "network-report-content-sha256:" + Hash(content)})
		identity, _ := json.Marshal(input.AssetID)
		commitments = append(commitments, [2]string{string(identity), input.SHA256})
	}
	b, _ := json.Marshal(commitments)
	s.Provenance = "untrusted exported configuration assertions; selected report inventory only; reports sha256:" + Hash(b)
	return assessment.Baseline(s)
}
