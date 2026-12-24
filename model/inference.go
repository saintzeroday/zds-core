package model

import "time"

// InferenceEvent is content-free task accounting stored in Core's audit log.
// Missing usage/cost/outcome information stays unknown, never implied zero.
type InferenceEvent struct {
	ContextSHA256      string          `json:"context_sha256,omitempty"`
	TaskWallMS         *int64          `json:"task_wall_ms,omitempty"`
	Version            int             `json:"version"`
	Kind               string          `json:"kind"`
	TaskID             string          `json:"task_id"`
	TraceID            string          `json:"trace_id"`
	InferenceID        string          `json:"inference_id,omitempty"`
	AgentRunID         string          `json:"agent_run_id,omitempty"`
	TenantID           string          `json:"tenant_id"`
	Classification     string          `json:"classification,omitempty"`
	Provider           string          `json:"provider,omitempty"`
	Model              string          `json:"model,omitempty"`
	Chain              string          `json:"chain,omitempty"`
	Attempt            int             `json:"attempt,omitempty"`
	Timestamp          time.Time       `json:"timestamp"`
	LatencyMS          int64           `json:"latency_ms,omitempty"`
	Status             string          `json:"status"`
	ErrorCategory      string          `json:"error_category,omitempty"`
	Usage              *InferenceUsage `json:"usage,omitempty"`
	EstimatedUSDMicros *int64          `json:"estimated_usd_micros,omitempty"`
	RateRevision       string          `json:"rate_revision,omitempty"`
	Rate               *InferenceRate  `json:"rate,omitempty"`
	CostBasis          string          `json:"cost_basis,omitempty"`
	HumanInterventions *int            `json:"human_interventions,omitempty"`
}

type InferenceUsage struct {
	CachedInputTokens        *int  `json:"cached_input_tokens,omitempty"`
	CacheCreationInputTokens *int  `json:"cache_creation_input_tokens,omitempty"`
	ReasoningTokens          *int  `json:"reasoning_tokens,omitempty"`
	InputTokens              int64 `json:"input_tokens"`
	OutputTokens             int64 `json:"output_tokens"`
	TotalTokens              int64 `json:"total_tokens"`
}

// InferenceTaskSummary never equates provider success with validated task success.
type InferenceTaskSummary struct {
	FallbackAttempts           int    `json:"fallback_attempts"`
	KnownCacheReadCalls        int    `json:"known_cache_read_calls"`
	CachedInputTokens          int64  `json:"cached_input_tokens"`
	KnownCacheCreationCalls    int    `json:"known_cache_creation_calls"`
	CacheCreationInputTokens   int64  `json:"cache_creation_input_tokens"`
	KnownReasoningCalls        int    `json:"known_reasoning_calls"`
	ReasoningTokens            int64  `json:"reasoning_tokens"`
	CompleteEstimatedUSDMicros *int64 `json:"complete_estimated_usd_micros,omitempty"`

	TaskWallMS         *int64 `json:"task_wall_ms,omitempty"`
	TaskID             string `json:"task_id"`
	StartedCalls       int    `json:"started_calls"`
	FinishedCalls      int    `json:"finished_calls"`
	FailedCalls        int    `json:"failed_calls"`
	UnfinishedCalls    int    `json:"unfinished_calls"`
	KnownUsageCalls    int    `json:"known_usage_calls"`
	InputTokens        int64  `json:"input_tokens"`
	OutputTokens       int64  `json:"output_tokens"`
	TotalTokens        int64  `json:"total_tokens"`
	LatencyMS          int64  `json:"latency_ms"`
	KnownEstimateCalls int    `json:"known_estimate_calls"`
	EstimatedUSDMicros int64  `json:"estimated_usd_micros"`
	Outcome            string `json:"outcome"`
	HumanInterventions *int   `json:"human_interventions,omitempty"`
}

// InferenceRate records the exact operator rate source used for an estimate.
// All prices are micro-USD per million standard tokens, not live provider rates.
type InferenceRate struct {
	CacheReadMicrosPerMillion     *int64 `json:"cache_read_usd_micros_per_million,omitempty"`
	CacheCreationMicrosPerMillion *int64 `json:"cache_creation_usd_micros_per_million,omitempty"`
	Provider                      string `json:"provider"`
	Model                         string `json:"model"`
	Revision                      string `json:"revision"`
	Source                        string `json:"source"`
	EffectiveDate                 string `json:"effective_date"`
	InputMicrosPerMillion         int64  `json:"input_usd_micros_per_million"`
	OutputMicrosPerMillion        int64  `json:"output_usd_micros_per_million"`
}
