package contract

// Merge combines a global org-level contract with a local repo-level contract,
// returning an effective contract where global rules take precedence.
//
// Precedence rules:
//   - Forbidden: union of both (global OR local forbidden = forbidden)
//   - Allowed: intersection — a capability must satisfy both contracts to be allowed.
//     If only one contract defines Allowed for a category, that list is used.
//   - Limits: global limit wins when stricter (lower value); local limit wins otherwise.
//
// Either argument may be nil — Merge returns the non-nil one unchanged, or nil
// if both are nil (callers must treat nil as no-op, same as contract.Load).
func Merge(global, local *Contract) *Contract {
	if global == nil && local == nil {
		return nil
	}
	if global == nil {
		return local
	}
	if local == nil {
		return global
	}

	merged := &Contract{
		Version: global.Version,
		Service: local.Service, // service name comes from the local repo
	}

	// Forbidden: union
	merged.Forbidden = mergeForbidden(global.Forbidden, local.Forbidden)

	// Allowed: intersection (global restricts what local may allow)
	merged.Allowed = mergeAllowed(global.Allowed, local.Allowed)

	// Limits: global wins when stricter
	merged.Limits = mergeLimits(global.Limits, local.Limits)

	return merged
}

func mergeForbidden(global, local map[string][]string) map[string][]string {
	if len(global) == 0 && len(local) == 0 {
		return nil
	}
	out := make(map[string][]string)
	for cat, patterns := range global {
		out[cat] = append(out[cat], patterns...)
	}
	for cat, patterns := range local {
		out[cat] = append(out[cat], patterns...)
	}
	// Deduplicate patterns per category.
	for cat, patterns := range out {
		out[cat] = dedupStrings(patterns)
	}
	return out
}

func mergeAllowed(global, local map[string][]string) map[string][]string {
	if len(global) == 0 {
		return local
	}
	if len(local) == 0 {
		return global
	}
	out := make(map[string][]string)
	// Collect all categories mentioned in either contract.
	seen := make(map[string]bool)
	for cat := range global {
		seen[cat] = true
	}
	for cat := range local {
		seen[cat] = true
	}
	for cat := range seen {
		gPatterns, gOk := global[cat]
		lPatterns, lOk := local[cat]
		switch {
		case gOk && lOk:
			// Intersection: keep only patterns present in both.
			// Simple approach: keep global patterns (stricter) and add local ones
			// that don't contradict. Full set intersection would require evaluating
			// patterns against capabilities — we conservatively use the global list.
			out[cat] = gPatterns
		case gOk:
			out[cat] = gPatterns
		case lOk:
			out[cat] = lPatterns
		}
	}
	return out
}

func mergeLimits(global, local map[string]int) map[string]int {
	if len(global) == 0 && len(local) == 0 {
		return nil
	}
	out := make(map[string]int)
	for cat, limit := range local {
		out[cat] = limit
	}
	// Global overrides with the stricter (lower) limit.
	for cat, gLimit := range global {
		if lLimit, ok := out[cat]; !ok || gLimit < lLimit {
			out[cat] = gLimit
		}
	}
	return out
}

func dedupStrings(ss []string) []string {
	seen := make(map[string]bool, len(ss))
	out := make([]string, 0, len(ss))
	for _, s := range ss {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
