package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"testing"
)

func TestLocalDiagnosticReusesIndependentVerifier(t *testing.T) {
	f, result, journal, policy := runLocalProof(t, true)
	for _, kind := range []string{"valid", "wrong-input", "wrong-output", "missing-journal", "changed-journal", "unexecuted"} {
		t.Run(kind, func(t *testing.T) {
			input := policy.InputSHA256
			artifact := bytes.Clone(result.Artifacts[0].Data)
			log := bytes.Clone(journal)
			h := f.h
			switch kind {
			case "wrong-input":
				input = sha256.Sum256([]byte("other intended input"))
			case "wrong-output":
				artifact[0] ^= 1
			case "missing-journal":
				log = nil
			case "changed-journal":
				log[0] ^= 1
			case "unexecuted":
				h = &LocalExecution{authority: f.h.authority, request: f.h.request}
			}
			r, err := h.VerifyDiagnostic(context.Background(), input, artifact, log)
			if kind == "valid" {
				if err != nil || r.TaskID != result.TaskID {
					t.Fatal(r, err)
				}
			} else if err == nil {
				t.Fatal("unverified observation accepted")
			}
		})
	}
}
