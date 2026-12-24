package modelrouter

// Counts are normalized so input includes cached/read/write tokens and output
// includes reasoning. Optional details are subsets, never additional totals.
func validUsage(u Usage) bool {
	if !u.Reported || u.PromptTokens < 0 || u.CompletionTokens < 0 || u.TotalTokens < 0 || int64(u.TotalTokens)-int64(u.PromptTokens) != int64(u.CompletionTokens) {
		return false
	}
	for _, d := range []struct {
		v   *int
		max int
	}{{u.CachedInputTokens, u.PromptTokens}, {u.CacheCreationInputTokens, u.PromptTokens}, {u.ReasoningTokens, u.CompletionTokens}} {
		if d.v != nil && (*d.v < 0 || *d.v > d.max) {
			return false
		}
	}
	if u.CachedInputTokens != nil && u.CacheCreationInputTokens != nil && *u.CachedInputTokens > u.PromptTokens-*u.CacheCreationInputTokens {
		return false
	}
	return true
}
