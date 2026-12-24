package modelrouter

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"sort"
	"time"

	"github.com/google/uuid"
)

const registryReportBytes = 256 << 10

// EvaluationEvidence is an imported observation, not authenticated proof of
// model quality. Operators must trust the origin of report files. The revision
// identifies exact bytes; it is not a signature or a provider attestation.
type EvaluationEvidence struct {
	report   EvaluationReport
	revision string
}

// ReadEvaluationEvidence bounds and snapshots one model-eval JSON artifact.
func ReadEvaluationEvidence(input io.Reader) (EvaluationEvidence, error) {
	data, err := io.ReadAll(io.LimitReader(input, registryReportBytes+1))
	if err != nil || len(data) > registryReportBytes {
		return EvaluationEvidence{}, fmt.Errorf("evaluation report exceeds input budget or cannot be read")
	}
	var report EvaluationReport
	if !decodeEvaluationJSON(string(data), &report) {
		return EvaluationEvidence{}, fmt.Errorf("invalid evaluation report JSON")
	}
	digest := sha256.Sum256(data)
	return EvaluationEvidence{report: report, revision: hex.EncodeToString(digest[:])}, nil
}

// EvaluationRegistryOptions defines trusted eligibility, never learned from a
// report. Library callers can snapshot registered Provider.Models here. A CLI
// inventory may instead declare operator-configured model names; neither proves
// current endpoint availability or authorizes dispatch.
type EvaluationRegistryOptions struct {
	EligibleModels map[string][]string
	MinRepetitions int
	MinPassPercent int
	MaxAge         time.Duration
}

type EvaluationRecommendation struct {
	Provider          string    `json:"provider"`
	Model             string    `json:"model"`
	RunID             string    `json:"run_id"`
	EvidenceRevision  string    `json:"evidence_sha256"`
	ObservedAt        time.Time `json:"observed_at"`
	Repetitions       int       `json:"repetitions"`
	Passed            int       `json:"passed"`
	Total             int       `json:"total"`
	MeanCaseLatencyNS int64     `json:"mean_case_latency_ns"`
}

type EvaluationExclusion struct {
	EvidenceRevision string `json:"evidence_sha256"`
	Reason           string `json:"reason"`
}

type EvaluationRanking struct {
	Version         string                     `json:"version"`
	FixtureSHA256   string                     `json:"fixture_sha256"`
	Classification  Classification             `json:"classification"`
	GeneratedAt     time.Time                  `json:"generated_at"`
	Basis           string                     `json:"basis"`
	MinRepetitions  int                        `json:"min_repetitions"`
	MinPassPercent  int                        `json:"min_pass_percent"`
	MaxAgeSeconds   int64                      `json:"max_age_seconds"`
	Recommendations []EvaluationRecommendation `json:"recommendations"`
	Excluded        []EvaluationExclusion      `json:"excluded"`
}

// RankEvaluationEvidence recommends only for this exact synthetic task suite.
// It neither routes requests nor changes defaults. Security eligibility precedes
// quality/latency comparison; absent cost data never becomes a free-call claim.
func RankEvaluationEvidence(ctx context.Context, evidence []EvaluationEvidence, opts EvaluationRegistryOptions) (*EvaluationRanking, error) {
	if err := ValidateClassification(ctx); err != nil {
		return nil, err
	}
	classification, scoped := ClassificationFromContext(ctx)
	if !scoped || classification == ClassificationRestricted || classification == ClassificationOfflineOnly {
		return nil, fmt.Errorf("registry requires a supported explicit evaluation classification")
	}
	if len(evidence) == 0 || len(evidence) > 32 || len(opts.EligibleModels) == 0 || opts.MinRepetitions < 1 || opts.MinRepetitions > 10 || opts.MinPassPercent < 1 || opts.MinPassPercent > 100 || opts.MaxAge < time.Hour || opts.MaxAge > 90*24*time.Hour {
		return nil, fmt.Errorf("invalid evaluation registry bounds")
	}
	now := time.Now().UTC()
	ranking := &EvaluationRanking{Version: evaluationFixtureVersion, FixtureSHA256: evaluationFixtureDigest(), Classification: classification, GeneratedAt: now, Basis: "exact_suite_pass_rate_then_mean_case_latency_no_cost_ranking", MinRepetitions: opts.MinRepetitions, MinPassPercent: opts.MinPassPercent, MaxAgeSeconds: int64(opts.MaxAge / time.Second), Recommendations: []EvaluationRecommendation{}, Excluded: []EvaluationExclusion{}}
	seenRuns := map[string]bool{}
	for _, entry := range evidence {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		report := entry.report
		reason, repeats, latency := validateRegistryReport(report, ranking.FixtureSHA256, now, opts.MaxAge)
		if reason == "" && seenRuns[report.RunID] {
			reason = "duplicate_run"
		}
		if reason == "" {
			seenRuns[report.RunID] = true
		}
		if reason == "" && (report.Classification != classification || !ProviderAllowed(ctx, report.Provider)) {
			reason = "policy_denied"
		}
		if reason == "" && !slices.Contains(opts.EligibleModels[report.Provider], report.Model) {
			reason = "model_not_eligible"
		}
		if reason == "" && repeats < opts.MinRepetitions {
			reason = "insufficient_repetitions"
		}
		if reason == "" && report.Passed*100 < report.Total*opts.MinPassPercent {
			reason = "below_pass_floor"
		}
		if reason != "" {
			ranking.Excluded = append(ranking.Excluded, EvaluationExclusion{entry.revision, reason})
			continue
		}
		ranking.Recommendations = append(ranking.Recommendations, EvaluationRecommendation{report.Provider, report.Model, report.RunID, entry.revision, report.StartedAt, repeats, report.Passed, report.Total, latency / int64(report.Total)})
	}
	// A model with several selected runs has several observations, not inflated
	// confidence through pooling. Tie-breaking is stable and explicit.
	sort.SliceStable(ranking.Recommendations, func(i, j int) bool {
		a, b := ranking.Recommendations[i], ranking.Recommendations[j]
		if a.Passed*b.Total != b.Passed*a.Total {
			return a.Passed*b.Total > b.Passed*a.Total
		}
		if a.MeanCaseLatencyNS != b.MeanCaseLatencyNS {
			return a.MeanCaseLatencyNS < b.MeanCaseLatencyNS
		}
		if a.Provider != b.Provider {
			return a.Provider < b.Provider
		}
		if a.Model != b.Model {
			return a.Model < b.Model
		}
		return a.RunID < b.RunID
	})
	return ranking, nil
}

func validateRegistryReport(report EvaluationReport, digest string, now time.Time, maxAge time.Duration) (string, int, int64) {
	if report.Version != evaluationFixtureVersion || report.FixtureSHA256 != digest || report.FixtureProvenance != "hand_authored_synthetic" {
		return "incompatible_fixture", 0, 0
	}
	if report.ResponseProvenance != "provider_response" || report.Provider == "synthetic" {
		return "not_model_evidence", 0, 0
	}
	if _, err := uuid.Parse(report.RunID); err != nil {
		return "invalid_run_provenance", 0, 0
	}
	if !validRateID(report.Provider) || !validRateID(report.Model) || report.StartedAt.IsZero() || report.StartedAt.After(now) || now.Sub(report.StartedAt) > maxAge {
		return "invalid_or_stale_provenance", 0, 0
	}
	fixtures := evaluationFixtures()
	if len(report.Results) < len(fixtures) || len(report.Results) > 10*len(fixtures) || len(report.Results)%len(fixtures) != 0 || report.Total != len(report.Results) || report.Errors != 0 || report.NotRun != 0 {
		return "incomplete_run", 0, 0
	}
	repeats := len(report.Results) / len(fixtures)
	kinds := map[string]string{}
	for _, f := range fixtures {
		kinds[f.ID] = f.Kind
	}
	seen := map[string]bool{}
	tasks := map[string]bool{}
	passed, failed := 0, 0
	var latency int64
	for _, row := range report.Results {
		key := fmt.Sprintf("%s/%d", row.CaseID, row.Repetition)
		if kinds[row.CaseID] == "" || row.Kind != kinds[row.CaseID] || row.Repetition < 1 || row.Repetition > repeats || seen[key] || tasks[row.TaskID] {
			return "invalid_case_coverage", 0, 0
		}
		if _, err := uuid.Parse(row.TaskID); err != nil {
			return "invalid_case_provenance", 0, 0
		}
		seen[key], tasks[row.TaskID] = true, true
		// One router dispatch per fixture; larger/future controller workflows
		// require a new suite contract, rather than silently changing this one.
		if row.ProviderCalls != 1 || row.LatencyNS <= 0 || row.LatencyNS > int64(3*time.Minute) {
			return "invalid_case_measurement", 0, 0
		}
		latency += row.LatencyNS
		switch row.Status {
		case "pass":
			if row.Reason != "valid" {
				return "invalid_case_result", 0, 0
			}
			passed++
		case "fail":
			switch row.Reason {
			case "missing_response", "unexpected_tool_call", "response_too_large", "invalid_action_schema", "incorrect_action", "invalid_decision_schema", "incorrect_decision", "incorrect_evidence":
			default:
				return "invalid_case_result", 0, 0
			}
			failed++
		default:
			return "incomplete_run", 0, 0
		}
		if row.Usage == nil {
			if row.UsageProvenance != "unavailable" {
				return "invalid_usage_provenance", 0, 0
			}
		} else if row.UsageProvenance != "adapter_reported" || !validUsage(*row.Usage) {
			return "invalid_usage_provenance", 0, 0
		}
	}
	if report.Passed != passed || report.Failed != failed {
		return "inconsistent_totals", 0, 0
	}
	return "", repeats, latency
}

func evaluationFixtureDigest() string {
	encoded, _ := json.Marshal(struct {
		Fixtures         []evaluationFixture
		ControllerSystem string
		DecisionSystem   string
		DecisionSchema   json.RawMessage
		ControllerSchema json.RawMessage
	}{evaluationFixtures(), controllerSystemPrompt, evaluationDecisionSystem, evaluationDecisionSchema, controllerIntentSchema})
	digest := sha256.Sum256(encoded)
	return hex.EncodeToString(digest[:])
}
