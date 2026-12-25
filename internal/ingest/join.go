package ingest

import (
	"path/filepath"
	"strings"

	"github.com/tass-security/tass/internal/storage"
)

// DefaultProximity is the default line-delta tolerance for proximity joins.
const DefaultProximity = 5

// JoinResult is the outcome of matching one RawFinding against capability locations.
type JoinResult struct {
	// Bucket is one of "matched", "unmatched", "no_hint" (PP-2).
	// no_hint: no usable location extracted — data-quality/parse problem.
	// unmatched: location extracted but no capability matched — real gap.
	// matched: location joined to a capability.
	Bucket          string
	MatchedCapID    string
	MatchConfidence string // "exact" | "proximity" | ""
	// CategoryMismatch is true when the finding's vulnerability category does not
	// align with the matched capability's TASS category. Recorded but not blocking.
	CategoryMismatch bool
}

// JoinFinding classifies one RawFinding against the repo's capability locations.
// proximity is the maximum |line_delta| for a proximity match.
func JoinFinding(finding RawFinding, locs []storage.CapabilityLocation, proximity int) JoinResult {
	if len(finding.LocationHints) == 0 {
		return JoinResult{Bucket: "no_hint"}
	}
	// Use the highest-confidence hint (first entry, as ordered by the adapter).
	hint := finding.LocationHints[0]
	if hint.File == "" {
		return JoinResult{Bucket: "no_hint"}
	}
	normalizedHint := normalizeFile(hint.File)

	// Nearest-first proximity: track the closest cap within tolerance.
	// True tie (two caps at identical delta from the finding): abstain rather than
	// mis-attribute the vulnerability to the wrong capability (D-19 / OO-2).
	// First-found is not used — arbitrary scan order must not decide attribution.
	var nearestMatch *storage.CapabilityLocation
	var nearestDelta int
	var nearestTied bool

	for i := range locs {
		loc := &locs[i]
		if normalizeFile(loc.File) != normalizedHint {
			continue
		}
		delta := loc.Line - hint.Line
		if delta < 0 {
			delta = -delta
		}
		if delta == 0 {
			// Exact match — return immediately, cannot beat this.
			return JoinResult{
				Bucket:           "matched",
				MatchedCapID:     loc.CapID,
				MatchConfidence:  "exact",
				CategoryMismatch: categoryMismatch(finding.Category, loc.Category),
			}
		}
		if delta > proximity {
			continue
		}
		if nearestMatch == nil {
			nearestMatch = loc
			nearestDelta = delta
			nearestTied = false
		} else if delta < nearestDelta {
			nearestMatch = loc
			nearestDelta = delta
			nearestTied = false
		} else if delta == nearestDelta {
			// True tie: two caps equidistant from the finding. Abstain.
			nearestTied = true
		}
	}

	if nearestMatch != nil && !nearestTied {
		return JoinResult{
			Bucket:           "matched",
			MatchedCapID:     nearestMatch.CapID,
			MatchConfidence:  "proximity",
			CategoryMismatch: categoryMismatch(finding.Category, nearestMatch.Category),
		}
	}
	return JoinResult{Bucket: "unmatched"}
}

func normalizeFile(p string) string {
	clean := filepath.ToSlash(filepath.Clean(p))
	return strings.TrimPrefix(clean, "./")
}

// categoryMismatch returns true when the Claude Security vulnerability category slug
// does not align with the TASS capability category. Recorded but never blocks the match.
func categoryMismatch(findingCategory, capCategory string) bool {
	// Map Claude Security slugs to the TASS CapCategory values they should align with.
	alignment := map[string]string{
		"sql-injection":         "database_operation",
		"command-injection":     "privilege_pattern",
		"path-traversal":        "filesystem_operation",
		"ssrf":                  "network_access",
		"hardcoded-secret":      "privilege_pattern",
		"improper-authorization": "privilege_pattern",
		"auth-bypass":           "privilege_pattern",
	}
	expected, ok := alignment[findingCategory]
	if !ok {
		return false // unknown category → no opinion
	}
	return capCategory != expected
}
