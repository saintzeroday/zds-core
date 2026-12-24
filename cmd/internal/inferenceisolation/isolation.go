// Package inferenceisolation binds trusted CLI configuration to the exact
// enforced process provider; it performs no model execution during setup.
package inferenceisolation

import (
	"context"
	"fmt"
	"slices"

	"github.com/saintzeroday/zds-core/pkg/modelrouter"
)

// Prepare validates classification and allowlists before opening explicit
// runtime/model files. The caller registers exactly the returned provider and
// closes it on exit. Other provider constructors must not run for this scope.
func Prepare(ctx context.Context, cfg *modelrouter.Config, requested *string) (context.Context, *modelrouter.IsolatedProcessProvider, error) {
	if requested == nil {
		return ctx, nil, modelrouter.ValidateClassification(ctx)
	}
	classification := modelrouter.Classification(*requested)
	if classification != modelrouter.ClassificationRestricted && classification != modelrouter.ClassificationOfflineOnly {
		next, err := modelrouter.WithClassification(ctx, classification, cfg.ClassificationPolicy)
		return next, nil, err
	}
	deny := func(err error) (context.Context, *modelrouter.IsolatedProcessProvider, error) {
		next, _ := modelrouter.WithClassification(ctx, classification, cfg.ClassificationPolicy)
		return next, nil, err
	}
	if err := modelrouter.ValidateClassification(ctx); err != nil {
		return deny(err)
	}
	if parent, scoped := modelrouter.ClassificationFromContext(ctx); scoped && parent != classification {
		return deny(fmt.Errorf("nested scope cannot change classification"))
	}
	name := modelrouter.IsolatedProcessProviderName
	pc, ok := cfg.Providers[name]
	if !modelrouter.ProviderAllowed(ctx, name) || !slices.Contains(cfg.ClassificationPolicy[classification], name) || !ok || !pc.Enabled || pc.Isolated == nil {
		return deny(fmt.Errorf("classification requires an approved configured isolated runtime"))
	}
	if pc.DefaultModel != "" && pc.DefaultModel != pc.Isolated.ModelID {
		return deny(fmt.Errorf("isolated default model does not match runtime model"))
	}
	provider, err := modelrouter.NewIsolatedProcessProvider(*pc.Isolated)
	if err != nil {
		return deny(err)
	}
	next, err := modelrouter.WithIsolatedClassification(ctx, classification, cfg.ClassificationPolicy, provider)
	if err != nil {
		provider.Close()
		return next, nil, err
	}
	return next, provider, nil
}
