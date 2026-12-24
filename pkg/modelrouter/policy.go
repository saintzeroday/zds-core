package modelrouter

import "context"

type providerAllowlistKey struct{}

// WithProviderAllowlist restricts a task to destinations approved by trusted
// application policy. An explicit empty list denies every provider. Nested
// scopes can narrow the parent scope but cannot widen it. The model must never
// supply this list. This is not endpoint/network isolation: callers must enforce
// classification, retention, and local/offline requirements before approval.
func WithProviderAllowlist(ctx context.Context, names []string) context.Context {
	allowed := make(map[string]bool, len(names))
	for _, name := range names {
		if ProviderAllowed(ctx, name) {
			allowed[name] = true
		}
	}
	return context.WithValue(ctx, providerAllowlistKey{}, allowed)
}

// ProviderAllowed reports eligibility within the task's trusted allowlist.
// Unscoped legacy requests retain the configured provider behavior.
func ProviderAllowed(ctx context.Context, name string) bool {
	allowed, scoped := ctx.Value(providerAllowlistKey{}).(map[string]bool)
	return !scoped || allowed[name]
}
