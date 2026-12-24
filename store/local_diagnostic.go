package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	"github.com/saintzeroday/zds-core/pkg/execution"
)

// VerifyDiagnostic reuses the local Proof verifier for observation-only tools.
// It grants no execution authority and fabricates no remediation Finding. The
// caller can anchor the returned exact result and closed journal as custody.
func (h *LocalExecution) VerifyDiagnostic(ctx context.Context, intended [32]byte, artifact, journal []byte) (execution.ExecutionResult, error) {
	if ctx == nil || h == nil || h.authority == nil || len(artifact) > 128 || len(journal) > 1<<20 {
		return execution.ExecutionResult{}, execution.ErrDenied
	}
	if err := ctx.Err(); err != nil {
		return execution.ExecutionResult{}, err
	}
	h.mu.Lock()
	if h.result == nil {
		h.mu.Unlock()
		return execution.ExecutionResult{}, execution.ErrDenied
	}
	raw, err := json.Marshal(h.result)
	h.mu.Unlock()
	var result execution.ExecutionResult
	if err != nil || json.Unmarshal(raw, &result) != nil || sha256.Sum256(h.request.Task.Inputs["fixture.txt"]) != intended {
		return execution.ExecutionResult{}, execution.ErrDenied
	}
	want := []byte(hex.EncodeToString(intended[:]) + "  fixture.txt\n")
	if err := h.verifyLocalOutput(result, bytes.Clone(artifact), bytes.Clone(journal), want); err != nil {
		return execution.ExecutionResult{}, err
	}
	return result, nil
}
