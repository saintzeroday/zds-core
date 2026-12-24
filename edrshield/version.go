package edrshield

import "strings"

// compareAgentVersions orders dotted decimal agent/build versions. Missing
// segments count as zero. Non-numeric vendor suffixes have no shared ordering
// contract, so they are explicitly incomparable rather than compared lexically.
func compareAgentVersions(a, b string) (order int, comparable bool) {
	as, aok := agentVersionSegments(a)
	bs, bok := agentVersionSegments(b)
	if !aok || !bok {
		return 0, false
	}
	for i := 0; i < len(as) || i < len(bs); i++ {
		av, bv := "0", "0"
		if i < len(as) {
			av = as[i]
		}
		if i < len(bs) {
			bv = bs[i]
		}
		// Compare normalized decimal strings without machine-integer overflow.
		if len(av) < len(bv) {
			return -1, true
		}
		if len(av) > len(bv) {
			return 1, true
		}
		if order := strings.Compare(av, bv); order != 0 {
			return order, true
		}
	}
	return 0, true
}

func agentVersionSegments(version string) ([]string, bool) {
	parts := strings.Split(version, ".")
	for i, part := range parts {
		if part == "" {
			return nil, false
		}
		for _, digit := range part {
			if digit < '0' || digit > '9' {
				return nil, false
			}
		}
		parts[i] = strings.TrimLeft(part, "0")
		if parts[i] == "" {
			parts[i] = "0"
		}
	}
	return parts, true
}
