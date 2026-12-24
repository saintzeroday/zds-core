package modelrouter

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"strings"
	"time"
	"unicode"

	"github.com/saintzeroday/zds-core/model"
	"github.com/google/uuid"
)

// InferenceRecorder writes content-free events to a trusted application store.
// Configure it before dispatch. A failed start write prevents inference; a failed
// finish write stops fallback to avoid silently duplicating unaccounted calls.
type InferenceRecorder interface {
	RecordInference(context.Context, model.InferenceEvent) error
}

var ErrInferenceLedger = errors.New("inference accounting unavailable")

type RateCard = model.InferenceRate
type rateKey struct{ provider, model string }

func (r *Router) SetInferenceRecorder(recorder InferenceRecorder) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.recorder = recorder
}

// SetRateCards snapshots operator-supplied, versioned USD rates. Estimates use
// uncached standard tokens only and are never described as a provider invoice.
func (r *Router) SetRateCards(cards []RateCard) error {
	rates := make(map[rateKey]RateCard, len(cards))
	for _, card := range cards {
		if !validRateID(card.Provider) || !validRateID(card.Model) || !validRateID(card.Revision) || card.InputMicrosPerMillion < 0 || card.OutputMicrosPerMillion < 0 {
			return fmt.Errorf("invalid inference rate card")
		}
		if date, err := time.Parse("2006-01-02", card.EffectiveDate); err != nil || date.After(time.Now().UTC()) {
			return fmt.Errorf("rate card needs an effective date")
		}
		source, err := url.Parse(card.Source)
		if len(card.Source) > 1024 || err != nil || source.Scheme != "https" || source.Host == "" || source.User != nil || source.RawQuery != "" || source.Fragment != "" {
			return fmt.Errorf("rate card needs a public HTTPS source without credentials or query parameters")
		}
		for _, rate := range []*int64{card.CacheReadMicrosPerMillion, card.CacheCreationMicrosPerMillion} {
			if rate != nil && *rate < 0 {
				return fmt.Errorf("invalid cache rate")
			}
		}
		// Snapshot optional caller-owned pointers as well as the surrounding value.
		if card.CacheReadMicrosPerMillion != nil {
			v := *card.CacheReadMicrosPerMillion
			card.CacheReadMicrosPerMillion = &v
		}
		if card.CacheCreationMicrosPerMillion != nil {
			v := *card.CacheCreationMicrosPerMillion
			card.CacheCreationMicrosPerMillion = &v
		}
		key := rateKey{card.Provider, card.Model}
		if _, exists := rates[key]; exists {
			return fmt.Errorf("duplicate inference rate card")
		}
		rates[key] = card
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rates = rates
	return nil
}

func estimateCost(usage Usage, card RateCard) *int64 {
	if !validUsage(usage) {
		return nil
	}
	uncached := int64(usage.PromptTokens)
	cacheCost := new(big.Int)
	for _, part := range []struct {
		tokens *int
		price  *int64
	}{{usage.CachedInputTokens, card.CacheReadMicrosPerMillion}, {usage.CacheCreationInputTokens, card.CacheCreationMicrosPerMillion}} {
		if part.tokens == nil {
			if part.price != nil {
				return nil
			}
			continue
		}
		if *part.tokens == 0 {
			continue
		}
		if part.price == nil {
			return nil
		}
		uncached -= int64(*part.tokens)
		cacheCost.Add(cacheCost, new(big.Int).Mul(big.NewInt(int64(*part.tokens)), big.NewInt(*part.price)))
	}
	input := new(big.Int).Mul(big.NewInt(uncached), big.NewInt(card.InputMicrosPerMillion))
	input.Add(input, cacheCost)
	output := new(big.Int).Mul(big.NewInt(int64(usage.CompletionTokens)), big.NewInt(card.OutputMicrosPerMillion))
	total := new(big.Int).Add(input, output)
	total.Add(total, big.NewInt(999999)).Quo(total, big.NewInt(1000000))
	if !total.IsInt64() {
		return nil
	}
	cost := total.Int64()
	return &cost
}

func inferenceEvent(ctx context.Context) model.InferenceEvent {
	metadata, _ := ctx.Value(inferenceMetadataKey{}).(InferenceMetadata)
	classification, _ := ClassificationFromContext(ctx)
	_, contextHash, _ := TaskContextFromContext(ctx)
	return model.InferenceEvent{ContextSHA256: contextHash, Version: 1, TaskID: metadata.TaskID, TraceID: metadata.TraceID,
		TenantID: metadata.TenantID, AgentRunID: metadata.AgentRunID,
		Classification: string(classification), Timestamp: time.Now().UTC()}
}

func (r *Router) executeProvider(ctx context.Context, provider Provider, name string, messages []Message, opts CompletionOptions, chain string, attempt int) (*CompletionResponse, error) {
	r.mu.RLock()
	recorder, rate := r.recorder, r.rates[rateKey{name, opts.Model}]
	r.mu.RUnlock()
	if scope, ok := ctx.Value(researchScopeKey{}).(researchScope); ok {
		if provider != scope.provider || chain != "" {
			return nil, ErrResearchPolicy
		}
		recorder = scope.recorder
	}
	event := inferenceEvent(ctx)
	event.Kind, event.Status = "attempt_started", "started"
	event.InferenceID, event.Provider, event.Model = uuid.NewString(), name, opts.Model
	event.Chain, event.Attempt = chain, attempt
	if recorder != nil {
		if err := recorder.RecordInference(ctx, event); err != nil {
			return nil, ErrInferenceLedger
		}
	}
	if err := ctx.Err(); err != nil {
		// Keep the start/finish pair even if cancellation occurs during recording.
		return r.finishProvider(ctx, recorder, event, rate, nil, err, 0)
	}
	start := time.Now()
	resp, err := provider.Complete(ctx, messages, opts)
	elapsed := time.Since(start)
	if err == nil && resp == nil {
		err = errors.New("provider returned an empty response")
	}
	if err == nil && resp.Research != nil {
		metadata := InferenceMetadataFromContext(ctx)
		resp.TaskID, resp.TraceID, resp.InferenceID = metadata.TaskID, metadata.TraceID, event.InferenceID
		resp.Latency = elapsed
		err = ValidateResearchResponse(resp)
	}
	return r.finishProvider(ctx, recorder, event, rate, resp, err, elapsed)
}

func (r *Router) finishProvider(ctx context.Context, recorder InferenceRecorder, event model.InferenceEvent, rate RateCard, resp *CompletionResponse, err error, elapsed time.Duration) (*CompletionResponse, error) {
	r.recordInference(ctx, event.Provider, event.Model, event.Chain, event.InferenceID, event.Attempt, elapsed, resp, err)
	event.Kind, event.Status, event.Timestamp, event.LatencyMS = "attempt_finished", "ok", time.Now().UTC(), elapsed.Milliseconds()
	if err != nil {
		event.Status, event.ErrorCategory = "error", "provider_error"
		switch {
		case errors.Is(err, context.Canceled):
			event.ErrorCategory = "canceled"
		case errors.Is(err, context.DeadlineExceeded):
			event.ErrorCategory = "deadline_exceeded"
		}
	} else {
		resp.Latency = elapsed
		if validUsage(resp.Usage) {
			event.Usage = &model.InferenceUsage{InputTokens: int64(resp.Usage.PromptTokens), OutputTokens: int64(resp.Usage.CompletionTokens), TotalTokens: int64(resp.Usage.TotalTokens), CachedInputTokens: resp.Usage.CachedInputTokens, CacheCreationInputTokens: resp.Usage.CacheCreationInputTokens, ReasoningTokens: resp.Usage.ReasoningTokens}
		}
		// Token-only rate cards do not cover native research/tool charges.
		if rate.Revision != "" && resp.Research == nil {
			event.EstimatedUSDMicros = estimateCost(resp.Usage, rate)
			if event.EstimatedUSDMicros != nil {
				event.RateRevision, event.CostBasis, event.Rate = rate.Revision, "operator_standard_uncached_estimate", &rate
				if resp.Usage.CachedInputTokens != nil && *resp.Usage.CachedInputTokens > 0 || resp.Usage.CacheCreationInputTokens != nil && *resp.Usage.CacheCreationInputTokens > 0 {
					event.CostBasis = "operator_standard_cache_estimate"
				}
			}
		}
	}
	if recorder != nil {
		// The original call's cancellation must not erase its accounting event.
		auditCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer cancel()
		if recordErr := recorder.RecordInference(auditCtx, event); recordErr != nil {
			return nil, ErrInferenceLedger
		}
	}
	return resp, err
}

// RecordTaskOutcome is explicit: "executed" does not mean "validated_pass".
// Callers must supply the same task metadata used for the inference calls.
func (r *Router) RecordTaskOutcome(ctx context.Context, outcome string, humanInterventions *int) error {
	switch outcome {
	case "executed", "failed", "validated_pass", "validated_fail", "needs_review":
	default:
		return fmt.Errorf("invalid task outcome")
	}
	if humanInterventions != nil && *humanInterventions < 0 {
		return fmt.Errorf("human intervention count must be nonnegative")
	}
	r.mu.RLock()
	recorder := r.recorder
	r.mu.RUnlock()
	if scope, ok := ctx.Value(researchScopeKey{}).(researchScope); ok {
		recorder = scope.recorder
	}
	if recorder == nil {
		return nil
	}
	event := inferenceEvent(ctx)
	event.Kind, event.Status, event.HumanInterventions = "task_finished", outcome, humanInterventions
	if start := InferenceMetadataFromContext(ctx).StartedAt; !start.IsZero() {
		if elapsed := time.Since(start).Milliseconds(); elapsed >= 0 {
			event.TaskWallMS = &elapsed
		}
	}
	auditCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	if err := recorder.RecordInference(auditCtx, event); err != nil {
		return ErrInferenceLedger
	}
	return nil
}

func validRateID(s string) bool {
	if s == "" || len(s) > 256 {
		return false
	}
	for _, ch := range s {
		if !unicode.IsLetter(ch) && !unicode.IsDigit(ch) && !strings.ContainsRune("-_.:/@", ch) {
			return false
		}
	}
	return true
}
