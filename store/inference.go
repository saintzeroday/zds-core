package store

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/saintzeroday/zds-core/model"
)

// InferenceRecorder binds every event to one existing tenant. It reuses the
// append-only audit table; no prompt, response, API key or tool argument is stored.
type InferenceRecorder struct {
	db       *DB
	tenantID int64
}

func (db *DB) NewInferenceRecorder(tenantID int64) (*InferenceRecorder, error) {
	if tenantID <= 0 {
		return nil, fmt.Errorf("inference tenant must be positive")
	}
	var exists int
	if err := db.conn.QueryRow(`SELECT 1 FROM tenants WHERE id = ?`, tenantID).Scan(&exists); err != nil {
		return nil, fmt.Errorf("inference tenant unavailable")
	}
	return &InferenceRecorder{db: db, tenantID: tenantID}, nil
}

func boundedInferenceID(value string, required bool) bool {
	if required && value == "" || len(value) > 256 {
		return false
	}
	for _, ch := range value {
		if unicode.IsLetter(ch) || unicode.IsDigit(ch) || strings.ContainsRune("-_.:/@", ch) {
			continue
		}
		return false
	}
	return true
}

func validateInferenceEvent(event model.InferenceEvent, tenantID int64) error {
	if event.ContextSHA256 != "" {
		if len(event.ContextSHA256) != 64 {
			return fmt.Errorf("invalid task context digest")
		}
		if digest, err := hex.DecodeString(event.ContextSHA256); err != nil || len(digest) != 32 {
			return fmt.Errorf("invalid task context digest")
		}
	}
	if event.Version != 1 || event.TenantID != strconv.FormatInt(tenantID, 10) ||
		!boundedInferenceID(event.TaskID, true) || !boundedInferenceID(event.TraceID, true) ||
		!boundedInferenceID(event.InferenceID, event.Kind != "task_finished") ||
		!boundedInferenceID(event.Provider, event.Kind != "task_finished") ||
		!boundedInferenceID(event.Model, event.Kind != "task_finished") ||
		!boundedInferenceID(event.Chain, false) || !boundedInferenceID(event.AgentRunID, false) ||
		event.Timestamp.IsZero() || event.LatencyMS < 0 || event.TaskWallMS != nil && (event.Kind != "task_finished" || *event.TaskWallMS < 0) {
		return fmt.Errorf("invalid inference accounting event")
	}
	switch event.Classification {
	case "", "PUBLIC", "INTERNAL", "CONFIDENTIAL", "CUSTOMER", "RESTRICTED", "OFFLINE_ONLY":
	default:
		return fmt.Errorf("invalid inference classification")
	}
	switch event.Kind {
	case "attempt_started":
		if event.Status != "started" || event.Attempt < 1 || event.Usage != nil || event.EstimatedUSDMicros != nil {
			return fmt.Errorf("invalid inference start")
		}
	case "attempt_finished":
		if event.Status != "ok" && event.Status != "error" || event.Attempt < 1 {
			return fmt.Errorf("invalid inference completion")
		}
	case "task_finished":
		switch event.Status {
		case "executed", "failed", "validated_pass", "validated_fail", "needs_review":
		default:
			return fmt.Errorf("invalid task outcome")
		}
	default:
		return fmt.Errorf("invalid inference event kind")
	}
	switch event.ErrorCategory {
	case "", "provider_error", "canceled", "deadline_exceeded":
	default:
		return fmt.Errorf("invalid inference error category")
	}
	if event.Usage != nil && (event.Usage.InputTokens < 0 || event.Usage.OutputTokens < 0 || event.Usage.TotalTokens < 0) {
		return fmt.Errorf("invalid inference usage")
	}
	if event.EstimatedUSDMicros != nil && *event.EstimatedUSDMicros < 0 || event.HumanInterventions != nil && *event.HumanInterventions < 0 {
		return fmt.Errorf("invalid inference accounting quantity")
	}
	if event.Usage != nil {
		u := event.Usage
		if u.TotalTokens-u.InputTokens != u.OutputTokens {
			return fmt.Errorf("inconsistent inference usage")
		}
		for _, d := range []struct {
			v   *int
			max int64
		}{{u.CachedInputTokens, u.InputTokens}, {u.CacheCreationInputTokens, u.InputTokens}, {u.ReasoningTokens, u.OutputTokens}} {
			if d.v != nil && (*d.v < 0 || int64(*d.v) > d.max) {
				return fmt.Errorf("invalid inference usage detail")
			}
		}
		if u.CachedInputTokens != nil && u.CacheCreationInputTokens != nil && int64(*u.CachedInputTokens) > u.InputTokens-int64(*u.CacheCreationInputTokens) {
			return fmt.Errorf("overlapping cache counters")
		}
	}
	if event.Kind != "attempt_finished" && (event.Usage != nil || event.EstimatedUSDMicros != nil || event.Rate != nil || event.ErrorCategory != "") {
		return fmt.Errorf("invalid accounting fields for event")
	}
	if event.Kind == "attempt_finished" && (event.Status == "error" && (event.ErrorCategory == "" || event.Usage != nil || event.EstimatedUSDMicros != nil) || event.Status == "ok" && event.ErrorCategory != "") {
		return fmt.Errorf("inconsistent inference status")
	}
	if event.EstimatedUSDMicros != nil && (event.Usage == nil || event.Rate == nil || event.RateRevision == "" || event.RateRevision != event.Rate.Revision || event.Rate.Provider != event.Provider || event.Rate.Model != event.Model || (event.CostBasis != "operator_standard_uncached_estimate" && event.CostBasis != "operator_standard_cache_estimate")) {
		return fmt.Errorf("incomplete rate provenance")
	}
	if event.EstimatedUSDMicros == nil && (event.Rate != nil || event.RateRevision != "" || event.CostBasis != "") {
		return fmt.Errorf("rate without estimate")
	}
	if rate := event.Rate; rate != nil {
		if !boundedInferenceID(rate.Revision, true) || len(rate.Source) > 1024 || rate.InputMicrosPerMillion < 0 || rate.OutputMicrosPerMillion < 0 {
			return fmt.Errorf("invalid stored rate card")
		}
		source, err := url.Parse(rate.Source)
		if err != nil || source.Scheme != "https" || source.Host == "" || source.User != nil || source.RawQuery != "" || source.Fragment != "" {
			return fmt.Errorf("invalid rate source")
		}
		if date, err := time.Parse("2006-01-02", rate.EffectiveDate); err != nil || date.After(event.Timestamp) {
			return fmt.Errorf("invalid rate effective date")
		}
		for _, price := range []*int64{rate.CacheReadMicrosPerMillion, rate.CacheCreationMicrosPerMillion} {
			if price != nil && *price < 0 {
				return fmt.Errorf("invalid cache rate")
			}
		}
	}
	return nil
}

func (recorder *InferenceRecorder) RecordInference(ctx context.Context, event model.InferenceEvent) error {
	if err := validateInferenceEvent(event, recorder.tenantID); err != nil {
		return err
	}

	metadata, err := json.Marshal(event)
	if err != nil || len(metadata) > 8192 {
		return fmt.Errorf("inference accounting metadata exceeds budget")
	}
	_, err = recorder.db.conn.ExecContext(ctx, `INSERT INTO audit_events
		(tenant_id, action, user_id, username, ip_address, resource, resource_id, detail, success, metadata)
		VALUES (?, ?, '', '', '', 'inference_task', ?, '', ?, ?)`,
		recorder.tenantID, "ai."+event.Kind, event.TaskID, event.Status != "error" && event.Status != "failed" && event.Status != "validated_fail", string(metadata))
	return err
}

// InferenceTaskSummary reads a bounded tenant-scoped event set. Missing finishes
// remain visible, and unknown costs/usage do not count as known-free calls.
func (db *DB) InferenceTaskSummary(ctx context.Context, tenantID int64, taskID string) (*model.InferenceTaskSummary, error) {
	if tenantID <= 0 || !boundedInferenceID(taskID, true) {
		return nil, fmt.Errorf("invalid inference task scope")
	}
	rows, err := db.conn.QueryContext(ctx, `SELECT metadata FROM audit_events WHERE tenant_id = ? AND resource = 'inference_task' AND resource_id = ? ORDER BY id LIMIT 10001`, tenantID, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	summary := &model.InferenceTaskSummary{TaskID: taskID, Outcome: "unknown"}
	started, finished := map[string]model.InferenceEvent{}, map[string]bool{}
	count := 0
	for rows.Next() {
		count++
		if count > 10000 {
			return nil, fmt.Errorf("inference task event budget exceeded")
		}
		var encoded string
		if err := rows.Scan(&encoded); err != nil {
			return nil, err
		}
		var event model.InferenceEvent
		if len(encoded) > 8192 || json.Unmarshal([]byte(encoded), &event) != nil || event.TaskID != taskID || validateInferenceEvent(event, tenantID) != nil {
			return nil, fmt.Errorf("invalid stored inference accounting")
		}
		switch event.Kind {
		case "attempt_started":
			if _, exists := started[event.InferenceID]; exists {
				return nil, fmt.Errorf("duplicate inference start")
			}
			started[event.InferenceID] = event
			summary.StartedCalls++
			if event.Chain != "" && event.Attempt > 1 {
				summary.FallbackAttempts++
			}
		case "attempt_finished":
			start, exists := started[event.InferenceID]
			if !exists || finished[event.InferenceID] || start.Provider != event.Provider || start.Model != event.Model || start.TraceID != event.TraceID || start.Classification != event.Classification || start.Chain != event.Chain || start.Attempt != event.Attempt || start.AgentRunID != event.AgentRunID || start.ContextSHA256 != event.ContextSHA256 {
				return nil, fmt.Errorf("unmatched inference completion")
			}
			finished[event.InferenceID] = true
			summary.FinishedCalls++
			if event.Status == "error" {
				summary.FailedCalls++
			}
			if !addInferenceQuantity(&summary.LatencyMS, event.LatencyMS) {
				return nil, fmt.Errorf("inference latency overflow")
			}
			if event.Usage != nil {
				summary.KnownUsageCalls++
				for _, detail := range []struct {
					v     *int
					count *int
					total *int64
				}{{event.Usage.CachedInputTokens, &summary.KnownCacheReadCalls, &summary.CachedInputTokens}, {event.Usage.CacheCreationInputTokens, &summary.KnownCacheCreationCalls, &summary.CacheCreationInputTokens}, {event.Usage.ReasoningTokens, &summary.KnownReasoningCalls, &summary.ReasoningTokens}} {
					if detail.v != nil {
						*detail.count++
						if !addInferenceQuantity(detail.total, int64(*detail.v)) {
							return nil, fmt.Errorf("inference detail overflow")
						}
					}
				}

				if !addInferenceQuantity(&summary.InputTokens, event.Usage.InputTokens) || !addInferenceQuantity(&summary.OutputTokens, event.Usage.OutputTokens) || !addInferenceQuantity(&summary.TotalTokens, event.Usage.TotalTokens) {
					return nil, fmt.Errorf("inference token overflow")
				}
			}
			if event.EstimatedUSDMicros != nil {
				summary.KnownEstimateCalls++
				if !addInferenceQuantity(&summary.EstimatedUSDMicros, *event.EstimatedUSDMicros) {
					return nil, fmt.Errorf("inference estimate overflow")
				}
			}
		case "task_finished":
			summary.Outcome, summary.HumanInterventions, summary.TaskWallMS = event.Status, event.HumanInterventions, event.TaskWallMS
		default:
			return nil, fmt.Errorf("unknown stored inference event")
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if count == 0 {
		return nil, fmt.Errorf("inference task not found")
	}
	summary.UnfinishedCalls = summary.StartedCalls - summary.FinishedCalls
	if summary.UnfinishedCalls == 0 && summary.FinishedCalls > 0 && summary.KnownEstimateCalls == summary.FinishedCalls {
		v := summary.EstimatedUSDMicros
		summary.CompleteEstimatedUSDMicros = &v
	}
	return summary, nil
}

func addInferenceQuantity(total *int64, amount int64) bool {
	if amount < 0 || *total > math.MaxInt64-amount {
		return false
	}
	*total += amount
	return true
}

// InferenceRecorderForTenant resolves only the identifier, never enrollment keys.
func (db *DB) InferenceRecorderForTenant(slug string) (*InferenceRecorder, error) {
	if slug == "" {
		return nil, fmt.Errorf("inference tenant slug is required")
	}
	var tenantID int64
	if err := db.conn.QueryRow(`SELECT id FROM tenants WHERE slug = ?`, slug).Scan(&tenantID); err != nil {
		return nil, fmt.Errorf("inference tenant unavailable")
	}
	return &InferenceRecorder{db: db, tenantID: tenantID}, nil
}

func (recorder *InferenceRecorder) TenantID() string { return strconv.FormatInt(recorder.tenantID, 10) }
