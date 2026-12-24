package modelrouter

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"
)

// TaskContextManifest identifies the bounded evidence selected by the caller.
// It contains references and hashes, not evidence bodies or authorization. The
// caller must first bind trusted tenant, classification and provider policy.
type TaskContextManifest struct {
	Version         int                     `json:"version"`
	TaskID          string                  `json:"task_id"`
	TenantID        string                  `json:"tenant_id,omitempty"`
	Classification  Classification          `json:"classification"`
	MaxRequestBytes int                     `json:"max_request_bytes"`
	MaxOutputTokens int                     `json:"max_output_tokens"`
	Evidence        []TaskEvidenceReference `json:"evidence"`
}
type TaskEvidenceReference struct {
	ID          string    `json:"id"`
	SHA256      string    `json:"sha256"`
	Source      string    `json:"source"`
	CollectedAt time.Time `json:"collected_at"`
}
type taskManifestScope struct {
	manifest TaskContextManifest
	hash     string
	err      error
}
type taskManifestKey struct{}

// WithTaskContext snapshots the manifest. Nested contexts cannot replace its
// evidence or increase budgets. Invalid scope remains invalid downstream.
func WithTaskContext(ctx context.Context, manifest TaskContextManifest) (context.Context, error) {
	fail := func(err error) (context.Context, error) {
		return context.WithValue(ctx, taskManifestKey{}, taskManifestScope{err: err}), err
	}
	if prior, ok := ctx.Value(taskManifestKey{}).(taskManifestScope); ok && prior.err != nil {
		return ctx, prior.err
	}
	metadata := InferenceMetadataFromContext(ctx)
	classification, classified := ClassificationFromContext(ctx)
	if err := ValidateClassification(ctx); err != nil {
		return fail(err)
	}
	if manifest.Version != 1 || !validRateID(manifest.TaskID) || len(manifest.TenantID) > 256 || manifest.TaskID != metadata.TaskID || manifest.TenantID != metadata.TenantID || !classified || manifest.Classification != classification || manifest.MaxRequestBytes < 1 || manifest.MaxRequestBytes > 256<<10 || manifest.MaxOutputTokens < 1 || manifest.MaxOutputTokens > 8192 || len(manifest.Evidence) > 64 {
		return fail(fmt.Errorf("invalid task context manifest"))
	}
	seen := map[string]bool{}
	for _, ref := range manifest.Evidence {
		if !validRateID(ref.ID) || !validRateID(ref.Source) || len(ref.SHA256) != 64 || seen[ref.ID] || ref.CollectedAt.IsZero() || ref.CollectedAt.After(time.Now().UTC()) {
			return fail(fmt.Errorf("invalid task evidence reference"))
		}
		if _, err := hex.DecodeString(ref.SHA256); err != nil {
			return fail(fmt.Errorf("invalid task evidence digest"))
		}
		seen[ref.ID] = true
	}
	scope := taskManifestScope{manifest: manifest}
	scope.manifest.Evidence = append([]TaskEvidenceReference(nil), manifest.Evidence...)
	encoded, err := json.Marshal(scope.manifest)
	if err != nil || len(encoded) > 32<<10 {
		return fail(fmt.Errorf("task context manifest exceeds budget"))
	}
	digest := sha256.Sum256(encoded)
	scope.hash = hex.EncodeToString(digest[:])
	if prior, ok := ctx.Value(taskManifestKey{}).(taskManifestScope); ok {
		if prior.err != nil {
			scope = prior
		} else if prior.hash != scope.hash {
			scope.err = fmt.Errorf("nested task context cannot change manifest")
		}
	}
	return context.WithValue(ctx, taskManifestKey{}, scope), scope.err
}

func TaskContextFromContext(ctx context.Context) (TaskContextManifest, string, bool) {
	scope, ok := ctx.Value(taskManifestKey{}).(taskManifestScope)
	if !ok || scope.err != nil {
		return TaskContextManifest{}, "", false
	}
	scope.manifest.Evidence = append([]TaskEvidenceReference(nil), scope.manifest.Evidence...)
	return scope.manifest, scope.hash, true
}
func validateTaskContext(ctx context.Context, messages []Message, opts CompletionOptions) error {
	scope, ok := ctx.Value(taskManifestKey{}).(taskManifestScope)
	if !ok {
		return nil
	}
	if scope.err != nil {
		return scope.err
	}
	metadata := InferenceMetadataFromContext(ctx)
	class, classified := ClassificationFromContext(ctx)
	if metadata.TaskID != scope.manifest.TaskID || metadata.TenantID != scope.manifest.TenantID || !classified || class != scope.manifest.Classification {
		return fmt.Errorf("task context scope changed")
	}
	if opts.MaxTokens < 1 || opts.MaxTokens > scope.manifest.MaxOutputTokens {
		return fmt.Errorf("task output budget exceeded or unspecified")
	}
	// Count all prompt/schema/tool/stop bytes without building another large JSON
	// allocation. This is an explicit byte budget, never a fabricated token count.
	if len(messages) > 64 || len(opts.Tools) > 64 || len(opts.Stop) > 16 {
		return fmt.Errorf("task request element budget exceeded")
	}
	used := 0
	add := func(size int) bool {
		if size > scope.manifest.MaxRequestBytes-used {
			return false
		}
		used += size
		return true
	}
	for _, m := range messages {
		if !add(len(m.Role)) || !add(len(m.Content)) {
			return fmt.Errorf("task request byte budget exceeded")
		}
	}
	if !add(len(opts.JSONSchema)) {
		return fmt.Errorf("task request byte budget exceeded")
	}
	for _, tool := range opts.Tools {
		if !add(len(tool.Name)) || !add(len(tool.Description)) || !add(len(tool.Parameters)) {
			return fmt.Errorf("task request byte budget exceeded")
		}
	}
	for _, stop := range opts.Stop {
		if !add(len(stop)) {
			return fmt.Errorf("task request byte budget exceeded")
		}
	}
	return nil
}
