package modelrouter

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/google/uuid"
)

// InferenceMetadata identifies ZDS-owned work across nested model calls. Values
// must be opaque identifiers, never prompts, credentials, or customer content.
type InferenceMetadata struct {
	StartedAt  time.Time
	TaskID     string
	TraceID    string
	AgentRunID string
	TenantID   string
}

type inferenceMetadataKey struct{}

// WithInferenceMetadata carries task attribution across controller, bridge,
// and router calls. It does not send these fields to provider APIs.
func WithInferenceMetadata(ctx context.Context, metadata InferenceMetadata) context.Context {
	if metadata.TaskID != "" && metadata.StartedAt.IsZero() {
		metadata.StartedAt = time.Now()
	}
	return context.WithValue(ctx, inferenceMetadataKey{}, metadata)
}

func inferenceContext(ctx context.Context) context.Context {
	metadata, _ := ctx.Value(inferenceMetadataKey{}).(InferenceMetadata)
	if metadata.TaskID == "" {
		metadata.TaskID = uuid.NewString()
	}
	if metadata.TraceID == "" {
		metadata.TraceID = uuid.NewString()
	}
	return WithInferenceMetadata(ctx, metadata)
}

// recordInference extends the existing structured logger. Provider errors can
// contain response bodies or credentials, so only a bounded category is logged.
// Missing cost, cache, and token data on failures is unknown, not zero cost.
func (r *Router) recordInference(ctx context.Context, provider, model, chain, callID string, attempt int, elapsed time.Duration, resp *CompletionResponse, err error) {
	metadata, _ := ctx.Value(inferenceMetadataKey{}).(InferenceMetadata)
	attrs := []slog.Attr{
		slog.String("task_id", metadata.TaskID),
		slog.String("trace_id", metadata.TraceID),
		slog.String("inference_id", callID),
		slog.String("provider", provider),
		slog.String("model", model),
		slog.String("chain", chain),
		slog.Int("attempt", attempt),
		slog.Duration("latency", elapsed),
	}
	if classification, scoped := ClassificationFromContext(ctx); scoped {
		attrs = append(attrs, slog.String("classification", string(classification)))
	}
	if metadata.AgentRunID != "" {
		attrs = append(attrs, slog.String("agent_run_id", metadata.AgentRunID))
	}
	if metadata.TenantID != "" {
		attrs = append(attrs, slog.String("tenant_id", metadata.TenantID))
	}
	level := slog.LevelInfo
	if err != nil {
		category := "provider_error"
		switch {
		case errors.Is(err, context.Canceled):
			category = "canceled"
		case errors.Is(err, context.DeadlineExceeded):
			category = "deadline_exceeded"
		}
		attrs = append(attrs, slog.String("status", "error"), slog.String("error_category", category))
		level = slog.LevelWarn
	} else {
		resp.TaskID, resp.TraceID, resp.InferenceID = metadata.TaskID, metadata.TraceID, callID
		attrs = append(attrs, slog.String("status", "ok"),
			slog.Bool("usage_reported", resp.Usage.Reported),
			slog.Int("input_tokens", resp.Usage.PromptTokens),
			slog.Int("output_tokens", resp.Usage.CompletionTokens),
			slog.Int("total_tokens", resp.Usage.TotalTokens),
			slog.Int("tool_calls", len(resp.ToolCalls)))
	}
	r.logger.LogAttrs(ctx, level, "model inference", attrs...)
}

// InferenceMetadataFromContext returns a copy of the trusted identifiers.
func InferenceMetadataFromContext(ctx context.Context) InferenceMetadata {
	metadata, _ := ctx.Value(inferenceMetadataKey{}).(InferenceMetadata)
	return metadata
}
