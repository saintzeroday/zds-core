// Package egress adapts trusted application egress requirements to Core's
// existing modelrouter allowlist. It performs no dispatch, network access,
// endpoint verification, persistence, or automatic classification.
package egress

import (
	"context"
	"errors"
	"sort"

	"github.com/saintzeroday/zds-core/pkg/modelrouter"
	"github.com/saintzeroday/zds-core/shadowbuilder"
)

// Policy is trusted application configuration indexed by Core classification
// and application destination ID. Absent entries deny; there are no defaults or
// wildcards. Never populate it from model proposals or unvalidated request data.
type Policy map[modelrouter.Classification]map[string]Requirements

// Requirements describes one application destination, not a global policy
// schema. Providers maps exact router names to expected endpoint/configuration
// binding IDs. Both nil and empty maps deny every provider.
type Requirements struct {
	Providers        map[string]string
	RequireConsent   bool
	RequireLocal     bool
	RequireOffline   bool
	RequireRetention bool
}

// Metadata must be resolved by the trusted caller for the entire request,
// including history, retrieved data and attachments. Consent is an application
// assertion valid for this request/destination, not a model's claim of consent.
type Metadata struct {
	Classification modelrouter.Classification
	Destination    string
	Consented      bool
}

// EndpointEvidence is supplied by trusted application verification, keyed by
// exact router provider name. Verified means the caller verified this binding
// against the actual configured runtime/endpoint. A label, URL, provider name,
// or model assertion alone is not evidence. Offline means independently enforced
// isolation, not merely a local address. The adapter cannot attest these facts.
type EndpointEvidence struct {
	BindingID         string
	Verified          bool
	Local             bool
	Offline           bool
	RetentionApproved bool
}

// Reason is a bounded audit category. No input values are copied into it.
type Reason string

const (
	Allowed        Reason = "allowed"
	PolicyMissing  Reason = "policy_missing"
	ConsentMissing Reason = "consent_missing"
	NoEligible     Reason = "no_eligible_provider"
	ScopeDenied    Reason = "scope_denied"
)

// Decision contains metadata only, never prompts, endpoint IDs, provider names,
// credential fingerprints, arbitrary labels, or upstream errors. Eligible counts
// providers after parent narrowing, not successful dispatches.
type Decision struct {
	Reason   Reason
	Eligible int
}

// ErrDenied is returned for all refusals without embedding caller input.
var ErrDenied = errors.New("egress denied")

// Apply calculates eligible providers, binds the existing Core classification,
// and applies WithProviderAllowlist. Every refusal returns an explicit deny-all
// context even if the caller ignores ErrDenied. Parent restrictions, cancellation
// and trace values survive. Existing Core RESTRICTED/OFFLINE_ONLY restrictions
// remain in force; this adapter does not mint an isolated runtime capability.
//
// Input maps are read only and are not retained; the returned context snapshots
// eligible provider names and the Core classification. Do not mutate maps
// concurrently with Apply. Keep evidence and router configuration fixed through
// dispatch; changing endpoints requires fresh verification and a new decision.
// The returned context is mandatory for any subsequent router call. It is not
// safe audit data: it still contains the caller's original context values.
func Apply(ctx context.Context, policy Policy, metadata Metadata, evidence map[string]EndpointEvidence) (context.Context, Decision, error) {
	deny := func(reason Reason) (context.Context, Decision, error) {
		return modelrouter.WithProviderAllowlist(ctx, nil), Decision{Reason: reason}, ErrDenied
	}
	rule, ok := policy[metadata.Classification][metadata.Destination]
	if !ok || metadata.Destination == "" {
		return deny(PolicyMissing)
	}
	if rule.RequireConsent && !metadata.Consented {
		return deny(ConsentMissing)
	}
	var names []string
	for name, binding := range rule.Providers {
		e, found := evidence[name]
		if name == "" || binding == "" || !found || !e.Verified || e.BindingID != binding {
			continue
		}
		if (rule.RequireLocal && !e.Local) || (rule.RequireOffline && !e.Offline) ||
			(rule.RequireRetention && !e.RetentionApproved) {
			continue
		}
		names = append(names, name)
	}
	sort.Strings(names)
	// Reuse the classification scope as well: a nested application call must
	// not relabel a confidential conversation as public to evade its policy.
	scoped, err := modelrouter.WithClassification(ctx, metadata.Classification,
		modelrouter.ClassificationPolicy{metadata.Classification: names})
	if err != nil {
		return deny(ScopeDenied)
	}
	scoped = modelrouter.WithProviderAllowlist(scoped, names)
	count := 0
	for _, name := range names {
		if modelrouter.ProviderAllowed(scoped, name) {
			count++
		}
	}
	if count == 0 {
		return scoped, Decision{Reason: NoEligible}, ErrDenied
	}
	return scoped, Decision{Reason: Allowed, Eligible: count}, nil
}

// RedactText suppresses the entire string when the existing Shadow Builder
// credential detector matches, as execution.safeText does. Fingerprints (which
// include Last4, hashes and source labels) are deliberately discarded. No match
// returns the original text; that is NOT proof of privacy or absence of PII,
// encoded secrets, unsupported credentials, or sensitive context. This function
// neither authorizes egress nor downgrades classification. Do not log its output.
func RedactText(text string) (redacted string, matched bool) {
	if len(shadowbuilder.Redact(text, "egress")) > 0 {
		return "[redacted: possible credential]", true
	}
	return text, false
}
