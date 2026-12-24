package egress

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"unicode/utf8"

	"github.com/saintzeroday/zds-core/pkg/modelrouter"
)

// LoopbackConfig is the sole payload of the bounded local configuration path.
// Classification comes from trusted host policy before constructing a TaskSpec.
type LoopbackConfig struct {
	Secure bool   `json:"secure"`
	Note   string `json:"note,omitempty"`
}

type LoopbackDecision struct {
	Policy         string                     `json:"policy"`
	Classification modelrouter.Classification `json:"classification"`
	Action         string                     `json:"action"`
	Digest         string                     `json:"digest,omitempty"`
}

// PrepareLoopbackConfig applies the fixed local configuration egress policy.
// It never retains plaintext sensitive input or a redaction restoration mapping.
// Detector coverage is bounded; classification remains the trusted caller's job.
func PrepareLoopbackConfig(class modelrouter.Classification, secure bool, note string) ([]byte, LoopbackDecision, error) {
	d := LoopbackDecision{Policy: "loopback-config-v1", Action: "deny"}
	switch class {
	case modelrouter.ClassificationPublic, modelrouter.ClassificationInternal, modelrouter.ClassificationConfidential, modelrouter.ClassificationCustomer, modelrouter.ClassificationRestricted, modelrouter.ClassificationOfflineOnly:
		d.Classification = class
	default:
		return nil, d, ErrDenied
	}
	if len(note) > 1024 || !utf8.ValidString(note) {
		return nil, d, ErrDenied
	}
	if _, secret := RedactText(note); secret {
		return nil, d, ErrDenied
	}
	switch class {
	case modelrouter.ClassificationPublic, modelrouter.ClassificationInternal:
		d.Action = "allow"
	case modelrouter.ClassificationConfidential, modelrouter.ClassificationCustomer:
		d.Action = "redact"
		if note != "" {
			note = "[redacted]"
		}
	default:
		return nil, d, ErrDenied
	}
	b, err := json.Marshal(LoopbackConfig{secure, note})
	if err != nil {
		return nil, d, ErrDenied
	}
	sum := sha256.Sum256(b)
	d.Digest = hex.EncodeToString(sum[:])
	return b, d, nil
}

// DecodeLoopbackConfig accepts only canonical, bounded sanitized wire data.
// Requiring the secure field and exact canonical encoding also rejects duplicate
// keys, unknown fields and missing fields instead of interpreting them loosely.
func DecodeLoopbackConfig(raw []byte) (LoopbackConfig, error) {
	var c LoopbackConfig
	if len(raw) == 0 || len(raw) > 4096 {
		return c, ErrDenied
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&c) != nil {
		return c, ErrDenied
	}
	var extra any
	if dec.Decode(&extra) != io.EOF {
		return c, ErrDenied
	}
	b, _, err := PrepareLoopbackConfig(modelrouter.ClassificationPublic, c.Secure, c.Note)
	if err != nil || !bytes.Equal(raw, b) {
		return LoopbackConfig{}, ErrDenied
	}
	return c, nil
}
