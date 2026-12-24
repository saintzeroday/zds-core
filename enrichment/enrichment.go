// Package enrichment correlates threat-intelligence and contextual data onto
// findings, events, and alerts — IOC matching, asset context, geoip, DNS
// resolution, risk scoring, and tagging — so downstream consumers see enriched,
// scored records instead of raw ones.
//
// The model is a configurable pipeline: an Engine holds named ChainConfigs
// (a chain = ordered Steps, each Step naming an enricher Type) and a registry
// of EnricherFactory by type. Run/RunForTrigger walk a chain, instantiate each
// enricher, and pass a single mutable *EnrichmentData through them; each
// enricher reads data.Fields and writes data.Enrichments / RiskScore / Tags.
// The built-in enrichers and their type names are registered by RegisterDefaults
// (see enrichers.go); the Shodan enricher (shodan.go) is the one that makes real
// network calls. Cache (cache.go) is an optional TTL+LRU cache for lookups.
//
// Entry points: NewEngine, RegisterEnricher/RegisterDefaults, AddChain, Run,
// RunForTrigger. The Enricher interface is the extension point.
//
// Gotchas: OnFailure ("continue"|"stop"|"skip_remaining") controls chain
// behavior after a step error — errors are accumulated in data.Errors and are
// non-fatal by default. Several built-in enrichers (ioc_lookup, asset_context,
// geoip) are config-driven stubs standing in for real DB/GeoIP backends.
//
// Where to look if it breaks: "no enricher registered for type" → RegisterDefaults
// (or your custom RegisterEnricher) did not run; risk scores look wrong → the
// fixed weights in RiskScoreEnricher.Enrich.
package enrichment

import (
	"context"
	"fmt"
	"sync"
	"time"
)

// EnrichmentData is the data being enriched as it flows through the chain.
type EnrichmentData struct {
	TenantID    int64          `json:"tenant_id"`
	SourceType  string         `json:"source_type"` // "finding", "event", "alert"
	SourceID    string         `json:"source_id"`
	Fields      map[string]any `json:"fields"`      // current known fields
	Enrichments map[string]any `json:"enrichments"` // added enrichment data
	RiskScore   float64        `json:"risk_score"`
	Tags        []string       `json:"tags"`
	Errors      []string       `json:"errors"` // enrichment errors (non-fatal)
}

// Step is a single enrichment step in a chain.
type Step struct {
	Name    string            `json:"name"`
	Type    string            `json:"type"` // "ioc_lookup", "threat_intel", "geoip", "asset_context", "risk_score", "dns_resolve", "whois"
	Timeout time.Duration     `json:"timeout"`
	Config  map[string]string `json:"config"` // step-specific config
}

// ChainConfig defines an enrichment chain.
type ChainConfig struct {
	Name         string        `json:"name"`
	Trigger      string        `json:"trigger"` // "finding.created", "event.ingested", "alert.created"
	Steps        []Step        `json:"steps"`
	TotalTimeout time.Duration `json:"total_timeout"`
	OnFailure    string        `json:"on_failure"` // "continue", "stop", "skip_remaining"
}

// Enricher performs a specific type of enrichment.
type Enricher interface {
	Name() string
	Type() string
	Enrich(ctx context.Context, data *EnrichmentData) error
}

// EnricherFactory creates an Enricher from config.
type EnricherFactory func(config map[string]string) (Enricher, error)

// EnrichmentResult holds the outcome of running an enrichment chain.
type EnrichmentResult struct {
	ChainName      string          `json:"chain_name"`
	StartedAt      time.Time       `json:"started_at"`
	CompletedAt    time.Time       `json:"completed_at"`
	StepsCompleted int             `json:"steps_completed"`
	StepsTotal     int             `json:"steps_total"`
	FinalData      *EnrichmentData `json:"final_data"`
	StepResults    []StepResult    `json:"step_results"`
}

// StepResult holds the outcome of a single enrichment step.
type StepResult struct {
	StepName string        `json:"step_name"`
	Type     string        `json:"type"`
	Duration time.Duration `json:"duration"`
	Success  bool          `json:"success"`
	Error    string        `json:"error"`
}

// Engine runs enrichment chains.
type Engine struct {
	mu        sync.RWMutex
	enrichers map[string]EnricherFactory
	chains    []ChainConfig
}

// NewEngine creates a new enrichment engine.
func NewEngine() *Engine {
	return &Engine{
		enrichers: make(map[string]EnricherFactory),
		chains:    nil,
	}
}

// RegisterEnricher registers an enricher factory for a given type name.
func (e *Engine) RegisterEnricher(typeName string, factory EnricherFactory) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.enrichers[typeName] = factory
}

// AddChain validates and adds a chain configuration to the engine.
func (e *Engine) AddChain(config ChainConfig) error {
	if config.Name == "" {
		return fmt.Errorf("chain name is required")
	}
	if config.Trigger == "" {
		return fmt.Errorf("chain trigger is required")
	}
	if len(config.Steps) == 0 {
		return fmt.Errorf("chain must have at least one step")
	}
	switch config.OnFailure {
	case "continue", "stop", "skip_remaining":
		// valid
	case "":
		config.OnFailure = "continue"
	default:
		return fmt.Errorf("invalid on_failure value: %s", config.OnFailure)
	}
	for i, step := range config.Steps {
		if step.Name == "" {
			return fmt.Errorf("step %d: name is required", i)
		}
		if step.Type == "" {
			return fmt.Errorf("step %d: type is required", i)
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.chains = append(e.chains, config)
	return nil
}

// ListChains returns a copy of all configured chains.
func (e *Engine) ListChains() []ChainConfig {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]ChainConfig, len(e.chains))
	copy(out, e.chains)
	return out
}

// Run executes a named enrichment chain against the given data.
func (e *Engine) Run(ctx context.Context, chainName string, data *EnrichmentData) (*EnrichmentResult, error) {
	e.mu.RLock()
	var chain *ChainConfig
	for i := range e.chains {
		if e.chains[i].Name == chainName {
			c := e.chains[i]
			chain = &c
			break
		}
	}
	enrichers := e.enrichers
	e.mu.RUnlock()

	if chain == nil {
		return nil, fmt.Errorf("chain not found: %s", chainName)
	}

	if chain.TotalTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, chain.TotalTimeout)
		defer cancel()
	}

	result := &EnrichmentResult{
		ChainName:   chain.Name,
		StartedAt:   time.Now(),
		StepsTotal:  len(chain.Steps),
		StepResults: make([]StepResult, 0, len(chain.Steps)),
	}

	for _, step := range chain.Steps {
		factory, ok := enrichers[step.Type]
		if !ok {
			sr := StepResult{
				StepName: step.Name,
				Type:     step.Type,
				Success:  false,
				Error:    fmt.Sprintf("no enricher registered for type: %s", step.Type),
			}
			result.StepResults = append(result.StepResults, sr)
			data.Errors = append(data.Errors, sr.Error)
			if chain.OnFailure == "stop" {
				break
			}
			if chain.OnFailure == "skip_remaining" {
				break
			}
			continue
		}

		enricher, err := factory(step.Config)
		if err != nil {
			sr := StepResult{
				StepName: step.Name,
				Type:     step.Type,
				Success:  false,
				Error:    fmt.Sprintf("failed to create enricher: %v", err),
			}
			result.StepResults = append(result.StepResults, sr)
			data.Errors = append(data.Errors, sr.Error)
			if chain.OnFailure == "stop" || chain.OnFailure == "skip_remaining" {
				break
			}
			continue
		}

		stepStart := time.Now()

		var stepCtx context.Context
		var stepCancel context.CancelFunc
		if step.Timeout > 0 {
			stepCtx, stepCancel = context.WithTimeout(ctx, step.Timeout)
		} else {
			stepCtx, stepCancel = context.WithCancel(ctx)
		}

		err = enricher.Enrich(stepCtx, data)
		stepCancel()
		stepDur := time.Since(stepStart)

		sr := StepResult{
			StepName: step.Name,
			Type:     step.Type,
			Duration: stepDur,
			Success:  err == nil,
		}
		if err != nil {
			sr.Error = err.Error()
			data.Errors = append(data.Errors, fmt.Sprintf("%s: %v", step.Name, err))
		}

		result.StepResults = append(result.StepResults, sr)
		if sr.Success {
			result.StepsCompleted++
		}

		if err != nil {
			if chain.OnFailure == "stop" || chain.OnFailure == "skip_remaining" {
				break
			}
		}
	}

	result.CompletedAt = time.Now()
	result.FinalData = data
	return result, nil
}

// RunForTrigger finds all chains matching the given trigger and runs each.
func (e *Engine) RunForTrigger(ctx context.Context, trigger string, data *EnrichmentData) ([]*EnrichmentResult, error) {
	e.mu.RLock()
	var matching []string
	for _, c := range e.chains {
		if c.Trigger == trigger {
			matching = append(matching, c.Name)
		}
	}
	e.mu.RUnlock()

	if len(matching) == 0 {
		return nil, nil
	}

	var results []*EnrichmentResult
	for _, name := range matching {
		r, err := e.Run(ctx, name, data)
		if err != nil {
			return results, fmt.Errorf("chain %s: %w", name, err)
		}
		results = append(results, r)
	}
	return results, nil
}
