package modelrouter

import (
	"context"
	"fmt"
	"slices"
)

type isolatedProcessKey struct{}

// WithIsolatedClassification approves restricted/offline data only for this exact
// concrete enforced process runtime. A provider name or an embedded marker
// interface cannot confer this capability. Ordinary classification remains
// fail-closed for restricted/offline callers without the bound runtime.
func WithIsolatedClassification(ctx context.Context, classification Classification, policy ClassificationPolicy, provider *IsolatedProcessProvider) (context.Context, error) {
	scope := classificationScope{classification: classification}
	parent, nested := ctx.Value(classificationKey{}).(classificationScope)
	prior, _ := ctx.Value(isolatedProcessKey{}).(*IsolatedProcessProvider)
	switch {
	case nested && parent.err != nil:
		scope = parent
	case nested && parent.classification != classification:
		scope.classification = parent.classification
		scope.err = fmt.Errorf("nested scope cannot change classification")
	case classification != ClassificationRestricted && classification != ClassificationOfflineOnly:
		if !validClassification(classification) {
			scope.classification = ""
		}
		scope.err = fmt.Errorf("isolated classification requires RESTRICTED or OFFLINE_ONLY")
	case !provider.ready():
		scope.err = ErrIsolatedRuntime
	case prior != nil && prior != provider:
		scope.err = fmt.Errorf("nested scope cannot change isolated runtime")
	case !slices.Contains(policy[classification], IsolatedProcessProviderName):
		scope.err = fmt.Errorf("classification has no approval for isolated runtime")
	}
	var names []string
	if scope.err == nil {
		names = []string{IsolatedProcessProviderName}
	}
	ctx = WithProviderAllowlist(ctx, names)
	ctx = context.WithValue(ctx, classificationKey{}, scope)
	if scope.err == nil {
		ctx = context.WithValue(ctx, isolatedProcessKey{}, provider)
	}
	return ctx, scope.err
}

func requiresIsolatedProcess(ctx context.Context) bool {
	classification, _ := ClassificationFromContext(ctx)
	return classification == ClassificationRestricted || classification == ClassificationOfflineOnly
}

// These checks must run before any scanner or provider dispatch, including
// controller intent calls and each fallback/comparison destination.
func isolatedProviderAllowed(ctx context.Context, provider Provider) error {
	if !requiresIsolatedProcess(ctx) {
		return nil
	}
	bound, _ := ctx.Value(isolatedProcessKey{}).(*IsolatedProcessProvider)
	actual, ok := provider.(*IsolatedProcessProvider)
	if !ok || actual != bound || !bound.ready() {
		return fmt.Errorf("restricted inference requires its bound isolated runtime")
	}
	return nil
}
func isolatedGuardAllowed(ctx context.Context, guardPresent bool) error {
	if requiresIsolatedProcess(ctx) && guardPresent {
		return fmt.Errorf("configurable scanners are unsupported for isolated inference")
	}
	return nil
}
