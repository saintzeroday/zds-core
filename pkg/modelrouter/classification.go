package modelrouter

import (
	"context"
	"fmt"
)

// Classification is assigned by trusted application or operator policy, never
// inferred from model output. It describes the entire request context, including
// any retained conversation history and retrieved evidence.
type Classification string

const (
	ClassificationPublic       Classification = "PUBLIC"
	ClassificationInternal     Classification = "INTERNAL"
	ClassificationConfidential Classification = "CONFIDENTIAL"
	ClassificationCustomer     Classification = "CUSTOMER"
	ClassificationRestricted   Classification = "RESTRICTED"
	ClassificationOfflineOnly  Classification = "OFFLINE_ONLY"
)

// ClassificationPolicy lists providers independently approved for each data
// classification. There are no default approvals. Provider names alone establish
// neither retention compliance nor endpoint/network isolation. Policy must come
// from trusted application configuration, not model responses or request data.
type ClassificationPolicy map[Classification][]string

type classificationKey struct{}

type classificationScope struct {
	classification Classification
	err            error
}

// WithClassification binds a classification and snapshots its provider approvals
// into the context. Approvals intersect all enclosing provider allowlists. Nested
// scopes can narrow eligibility but cannot change classification: use a separate
// task and explicitly review its context for any reclassification.
//
// Invalid or unsupported requests return both an error and a deny-all context,
// so accidentally using that context after ignoring the error cannot dispatch.
// RESTRICTED and OFFLINE_ONLY are unsupported until an independently enforced
// isolated runtime is integrated; naming a provider "local" is not sufficient.
func WithClassification(ctx context.Context, classification Classification, policy ClassificationPolicy) (context.Context, error) {
	scope := classificationScope{classification: classification}
	parent, nested := ctx.Value(classificationKey{}).(classificationScope)
	switch {
	case nested && parent.err != nil:
		// An invalid enclosing scope cannot be repaired by a child.
		scope = parent
	case nested && parent.classification != classification:
		scope.classification = parent.classification
		scope.err = fmt.Errorf("nested scope cannot change classification")
	case !validClassification(classification):
		scope.classification = "" // never retain arbitrary input as telemetry
		scope.err = fmt.Errorf("classification is required and must be a supported value")
	case classification == ClassificationRestricted || classification == ClassificationOfflineOnly:
		scope.err = fmt.Errorf("classification %s requires an enforced isolated runtime; routing is unsupported", classification)
	}
	var approved []string
	if scope.err == nil {
		var ok bool
		approved, ok = policy[classification]
		if !ok {
			scope.err = fmt.Errorf("classification %s has no provider eligibility policy", classification)
		}
	}
	if scope.err != nil {
		approved = nil
	}
	ctx = WithProviderAllowlist(ctx, approved)
	ctx = context.WithValue(ctx, classificationKey{}, scope)
	return ctx, scope.err
}

// ClassificationFromContext returns a bounded classification label and whether
// classification was requested. An invalid value is represented by an empty
// label with scoped=true; callers must not treat that as an unscoped request.
func ClassificationFromContext(ctx context.Context) (classification Classification, scoped bool) {
	scope, scoped := ctx.Value(classificationKey{}).(classificationScope)
	return scope.classification, scoped
}

// ValidateClassification reports an invalid or unsupported classification scope
// before scanning or dispatch. Legacy unscoped requests retain existing behavior.
func ValidateClassification(ctx context.Context) error {
	scope, _ := ctx.Value(classificationKey{}).(classificationScope)
	return scope.err
}

func validClassification(classification Classification) bool {
	switch classification {
	case ClassificationPublic, ClassificationInternal, ClassificationConfidential,
		ClassificationCustomer, ClassificationRestricted, ClassificationOfflineOnly:
		return true
	default:
		return false
	}
}
