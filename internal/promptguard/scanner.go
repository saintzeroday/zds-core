package promptguard

import (
	"context"
	"math"
	"time"
)

// InputScanner analyzes input text before it reaches the LLM.
type InputScanner interface {
	Name() string
	ScanInput(ctx context.Context, input string) ScanResult
}

// OutputScanner analyzes LLM output for leaks, format violations, or anomalies.
type OutputScanner interface {
	Name() string
	ScanOutput(ctx context.Context, input, output string) ScanResult
}

// Pipeline chains multiple scanners into a single scan operation.
type Pipeline struct {
	inputScanners    []InputScanner
	outputScanners   []OutputScanner
	monitor          *Monitor
	threshold        float64 // block threshold (default 0.7)
	invalidThreshold bool
}

// PipelineOption configures the pipeline.
type PipelineOption func(*Pipeline)

// WithInputScanner adds an input scanner to the pipeline.
func WithInputScanner(s InputScanner) PipelineOption {
	return func(p *Pipeline) {
		p.inputScanners = append(p.inputScanners, s)
	}
}

// WithOutputScanner adds an output scanner to the pipeline.
func WithOutputScanner(s OutputScanner) PipelineOption {
	return func(p *Pipeline) {
		p.outputScanners = append(p.outputScanners, s)
	}
}

// WithMonitor attaches a behavioral monitor.
func WithMonitor(m *Monitor) PipelineOption {
	return func(p *Pipeline) {
		p.monitor = m
	}
}

// WithThreshold sets the block threshold (0.0-1.0). Default 0.7.
func WithThreshold(t float64) PipelineOption {
	return func(p *Pipeline) {
		p.threshold = t
		p.invalidThreshold = math.IsNaN(t) || math.IsInf(t, 0) || t < 0 || t > 1
	}
}

// NewPipeline creates a scanning pipeline with the given options.
func NewPipeline(opts ...PipelineOption) *Pipeline {
	p := &Pipeline{
		threshold: 0.7,
	}
	for _, opt := range opts {
		opt(p)
	}
	return p
}

// Invalid scanner outputs cannot safely be interpreted or serialized as-is.
func sanitizeScannerResult(r ScanResult) (ScanResult, bool, bool) {
	badScore := math.IsNaN(r.Score) || math.IsInf(r.Score, 0) || r.Score < 0 || r.Score > 1
	badVerdict := r.Verdict < VerdictClean || r.Verdict > VerdictMalicious
	if badScore || badVerdict {
		// Invalid scanner results cannot be trusted to provide safe names or reasons.
		r = ScanResult{Scanner: "scanner-failure", Verdict: VerdictMalicious, Score: 1, Reasons: []string{"invalid scanner result"}}
	}
	return r, badScore, badVerdict
}

// A broken scanner must not turn an incomplete scan into an allow decision or
// reveal panic contents, which may include the scanned input or secrets.
func runScanner(scan func() ScanResult) (result ScanResult) {
	completed := false
	defer func() {
		if !completed {
			_ = recover()
			result = ScanResult{Scanner: "scanner-failure", Verdict: VerdictMalicious, Score: 1, Reasons: []string{"scanner failed"}}
		}
	}()
	result = scan()
	completed = true
	return result
}

// ScanInput runs all input scanners and returns a combined result.
func (p *Pipeline) ScanInput(ctx context.Context, input string) PipelineResult {
	start := time.Now()
	var results []ScanResult
	var totalScore float64
	var invalidScore bool
	var invalidVerdict bool
	worstVerdict := VerdictClean

	for _, s := range p.inputScanners {
		if ctx.Err() != nil {
			break
		}
		r, badScore, badVerdict := sanitizeScannerResult(runScanner(func() ScanResult { return s.ScanInput(ctx, input) }))
		invalidScore = invalidScore || badScore
		invalidVerdict = invalidVerdict || badVerdict
		results = append(results, r)
		totalScore += r.Score
		if r.Verdict > worstVerdict {
			worstVerdict = r.Verdict
		}
	}

	score := 0.0
	if len(results) > 0 {
		score = totalScore / float64(len(results))
	}

	// if any scanner returned malicious, the composite should reflect that
	if !p.invalidThreshold && worstVerdict == VerdictMalicious && score < p.threshold {
		score = p.threshold
	}

	return PipelineResult{
		Verdict:  worstVerdict,
		Score:    score,
		Results:  results,
		Blocked:  p.invalidThreshold || invalidScore || invalidVerdict || ctx.Err() != nil || score >= p.threshold,
		Duration: time.Since(start),
	}
}

// ScanOutput runs all output scanners and returns a combined result.
func (p *Pipeline) ScanOutput(ctx context.Context, input, output string) PipelineResult {
	start := time.Now()
	var results []ScanResult
	var totalScore float64
	var invalidScore bool
	var invalidVerdict bool
	worstVerdict := VerdictClean

	for _, s := range p.outputScanners {
		if ctx.Err() != nil {
			break
		}
		r, badScore, badVerdict := sanitizeScannerResult(runScanner(func() ScanResult { return s.ScanOutput(ctx, input, output) }))
		invalidScore = invalidScore || badScore
		invalidVerdict = invalidVerdict || badVerdict
		results = append(results, r)
		totalScore += r.Score
		if r.Verdict > worstVerdict {
			worstVerdict = r.Verdict
		}
	}

	score := 0.0
	if len(results) > 0 {
		score = totalScore / float64(len(results))
	}

	if !p.invalidThreshold && worstVerdict == VerdictMalicious && score < p.threshold {
		score = p.threshold
	}

	return PipelineResult{
		Verdict:  worstVerdict,
		Score:    score,
		Results:  results,
		Blocked:  p.invalidThreshold || invalidScore || invalidVerdict || ctx.Err() != nil || score >= p.threshold,
		Duration: time.Since(start),
	}
}
