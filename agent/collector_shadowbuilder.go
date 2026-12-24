package agent

import (
	"context"
	"encoding/json"
	"time"

	"github.com/saintzeroday/zds-core/shadowbuilder"
)

// ShadowBuilderCollector scans user-writable locations on the endpoint for
// ungoverned self-built apps (the "Source B" endpoint slice of Shadow Builder
// Governance). It runs ONLY when the endpoint is consented — the underlying
// shadowbuilder.ScanEndpoint refuses otherwise. Findings are metadata-only:
// credentials are reduced to redacted fingerprints before they ever leave a host.
type ShadowBuilderCollector struct {
	cfg      shadowbuilder.EndpointConfig
	weights  shadowbuilder.RiskWeights
	interval time.Duration
}

// NewShadowBuilderCollector builds the collector. Pass consent and roots via cfg;
// if cfg.Roots is empty, the OS default user-writable roots are used.
func NewShadowBuilderCollector(cfg shadowbuilder.EndpointConfig, interval time.Duration) *ShadowBuilderCollector {
	if len(cfg.Roots) == 0 {
		cfg.Roots = shadowbuilder.DefaultEndpointRoots()
	}
	if interval <= 0 {
		interval = 6 * time.Hour
	}
	return &ShadowBuilderCollector{
		cfg:      cfg,
		weights:  shadowbuilder.DefaultRiskWeights(),
		interval: interval,
	}
}

// Name returns the collector's identifier used in event metadata.
func (c *ShadowBuilderCollector) Name() string { return "shadowbuilder" }

// Interval returns how often the collector should run.
func (c *ShadowBuilderCollector) Interval() time.Duration { return c.interval }

// Collect runs one endpoint scan and emits one event per discovered app. The
// event Data carries the JSON-encoded ShadowApp (redacted metadata only), which
// the server decodes and upserts into the shared store.
func (c *ShadowBuilderCollector) Collect(ctx context.Context) ([]CollectedEvent, error) {
	apps, err := shadowbuilder.ScanEndpoint(c.cfg, c.weights)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	events := make([]CollectedEvent, 0, len(apps))
	for _, app := range apps {
		blob, err := json.Marshal(app)
		if err != nil {
			continue
		}
		events = append(events, CollectedEvent{
			Timestamp: now,
			Source:    c.Name(),
			EventType: "shadow_app",
			Severity:  app.RiskTier,
			Data: map[string]string{
				"app":  string(blob),
				"path": app.Path,
				"risk": app.RiskTier,
			},
		})
	}
	return events, nil
}
