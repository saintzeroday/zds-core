package execution

// PolicyDigest binds synthetic approval evidence to the full copied policy,
// including resource ceilings and validation, rather than its display version.
// It conveys no authority and does not change Decide or Admit.
func (g *Guardian) PolicyDigest() string { return digest(g.policy) }
