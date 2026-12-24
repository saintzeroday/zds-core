// Package localconfig collects exactly one explicitly authorized disposable
// loopback configuration endpoint. It does not discover or scan other targets.
package localconfig

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/pkg/assessment"
	"github.com/saintzeroday/zds-core/pkg/execution"
	"github.com/saintzeroday/zds-core/store"
)

const Source = "local-config-http-v1"

// Observation retains exact canonical readback and its hash, separately from the
// normalized assessment. These are observed fixture settings, not device claims.
type Observation struct {
	Snapshot assessment.Snapshot `json:"snapshot"`
	Data     []byte              `json:"data"`
	SHA256   string              `json:"sha256"`
}

type Collector struct {
	db            *store.DB
	backend       *execution.LoopbackHTTPBackend
	tenant, asset int64
	task          string
}

// New pins an existing tenant-owned Asset; it never accepts destination input
// from a finding or server response. authorized is trusted host consent.
func New(db *store.DB, backend *execution.LoopbackHTTPBackend, tenant, asset int64, task string, authorized bool) (*Collector, error) {
	if db == nil || backend == nil || tenant <= 0 || asset <= 0 || task == "" || !authorized {
		return nil, execution.ErrDenied
	}
	boundTenant, _, authenticated := backend.AuthenticatedScope()
	if authenticated && boundTenant != tenant {
		return nil, execution.ErrDenied
	}
	a, err := db.GetAsset(asset, tenant)
	if err != nil || a == nil || a.IPAddress != "127.0.0.1" {
		return nil, execution.ErrDenied
	}
	return &Collector{db, backend, tenant, asset, task}, nil
}

func (c *Collector) Collect(ctx context.Context) (*Observation, error) {
	raw, err := c.backend.Observe(ctx, c.tenant, c.task)
	if err != nil {
		return nil, err
	}
	var cfg struct {
		Secure bool   `json:"secure"`
		Note   string `json:"note,omitempty"`
	}
	if err = json.Unmarshal(raw, &cfg); err != nil {
		return nil, errors.New("invalid local observation")
	}
	a, err := c.db.GetAsset(c.asset, c.tenant)
	if err != nil || a == nil {
		return nil, execution.ErrDenied
	}
	observed := time.Now().UTC()
	sum := sha256.Sum256(raw)
	hash := hex.EncodeToString(sum[:])
	provenance := "authorized loopback GET; sha256:" + hash
	if _, environment, authenticated := c.backend.AuthenticatedScope(); authenticated {
		endpoint := sha256.Sum256([]byte(c.backend.Endpoint()))
		provenance = "authorized authenticated HTTPS GET; environment:" + environment + "; endpoint-sha256:" + hex.EncodeToString(endpoint[:]) + "; sha256:" + hash
	}
	s := assessment.Snapshot{TenantID: c.tenant, Source: Source, Provenance: provenance, ObservedAt: observed.Unix(), Scope: []int64{c.asset}, Coverage: []assessment.Coverage{{AssetID: c.asset, Status: "complete"}}, Assets: []model.Asset{*a}, Findings: []model.Finding{}}
	if !cfg.Secure {
		fp := sha256.Sum256([]byte(fmt.Sprintf("%s|%d|%s|secure-disabled", Source, c.asset, c.backend.Endpoint())))
		f := model.Finding{TenantID: c.tenant, AssetID: c.asset, Scanner: Source, ScannerFindingID: "secure-disabled", Category: "configuration", Title: "Disposable configuration secure setting disabled", Severity: "medium", Service: c.backend.Endpoint(), Evidence: "observed secure=false; sha256:" + hash, FingerprintHash: hex.EncodeToString(fp[:]), State: model.StateOpen, DiscoveredAt: observed}
		id, _, err := c.db.UpsertFinding(&f)
		if err != nil {
			return nil, err
		}
		if err = c.db.ReopenLocalConfigurationFinding(ctx, c.tenant, id, c.backend.Endpoint(), hash); err != nil {
			return nil, err
		}
		stored, err := c.db.GetFinding(id, c.tenant)
		if err != nil || stored == nil {
			return nil, errors.New("collected finding unavailable")
		}
		// A collection is an observation. It cannot independently close a finding.
		s.Findings = append(s.Findings, *stored)
	}
	s, err = assessment.Baseline(s)
	if err != nil {
		return nil, err
	}
	_, err = c.db.InsertAuditEvent(c.tenant, "local.collector.observed", "local-collector", "", "", "synthetic_authority", c.task, "bounded configuration observation", true, `{"sha256":"`+hash+`"}`)
	if err != nil {
		return nil, err
	}
	return &Observation{s, raw, hash}, nil
}
