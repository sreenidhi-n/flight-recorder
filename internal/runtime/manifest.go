package runtime

import (
	"path"
	"regexp"
	"strings"

	"github.com/tass-security/tass/pkg/contracts"
	"github.com/tass-security/tass/pkg/manifest"
)

// ManifestEndpoint is a hostname pattern extracted from a manifest entry.
type ManifestEndpoint struct {
	Pattern     string                `json:"pattern"`
	CapID       string                `json:"cap_id"`
	CapName     string                `json:"cap_name"`
	Category    contracts.CapCategory `json:"category"`
	MatchSource string                `json:"match_source"` // "explicit" | "scraped" (LL-4 / AP-5)
}

// hostnameRe matches hostnames (including wildcards) embedded in free-form text.
var hostnameRe = regexp.MustCompile(
	`(?i)(?:\*\.)?(?:[a-z0-9](?:[a-z0-9\-]*[a-z0-9])?\.)+[a-z]{2,}`,
)

// urlSchemeRe strips scheme prefixes so we can find the host part.
var urlSchemeRe = regexp.MustCompile(`^https?://`)

// ExtractNetworkEndpoints returns all hostname patterns found in the manifest
// entries with category network_access, external_api, or llm_execution.
//
// Two-pass strategy (AP-5 / LL-4):
//   - Pass 1: explicit Endpoints[] field (post-T-9 caps). MatchSource = "explicit".
//     Applies to network_access, external_api, and llm_execution (gateway-declared
//     wrapper caps — ZZ-1 / D-70).
//   - Pass 2: scraper fallback on Name + Note (pre-T-9 caps with no Endpoints[]).
//     MatchSource = "scraped". Only runs when Endpoints[] is empty for that entry.
//     Skipped for llm_execution caps — dep cap names are module paths, not hostnames.
func ExtractNetworkEndpoints(m *manifest.Manifest) []ManifestEndpoint {
	var out []ManifestEndpoint
	seen := make(map[string]bool)

	for _, entry := range m.Capabilities {
		isLLM := entry.Category == contracts.CatLLMExecution
		if entry.Category != contracts.CatNetworkAccess && entry.Category != contracts.CatExternalAPI && !isLLM {
			continue
		}

		// Pass 1: explicit Endpoints[] field.
		if len(entry.Endpoints) > 0 {
			for _, ep := range entry.Endpoints {
				ep = strings.ToLower(strings.TrimSpace(ep))
				// Strip URL scheme so patterns are plain hostnames.
				ep = urlSchemeRe.ReplaceAllString(ep, "")
				if idx := strings.IndexByte(ep, '/'); idx != -1 {
					ep = ep[:idx]
				}
				if ep == "" {
					continue
				}
				key := entry.ID + "|" + ep
				if seen[key] {
					continue
				}
				seen[key] = true
				out = append(out, ManifestEndpoint{
					Pattern:     ep,
					CapID:       entry.ID,
					CapName:     entry.Name,
					Category:    entry.Category,
					MatchSource: "explicit",
				})
			}
			continue // skip scraper for this entry
		}

		// Pass 2: scraper fallback (pre-T-9 network_access / external_api caps only).
		// LLM wrapper dep caps have no Endpoints[] when the gateway is undeclared;
		// their Name is a module path ("corp/ai/llmclient"), not a hostname — scraping
		// produces nothing useful, so skip Pass 2 for them entirely.
		if isLLM {
			continue
		}
		for _, p := range hostnamesFromEntry(entry) {
			key := entry.ID + "|" + p
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, ManifestEndpoint{
				Pattern:     p,
				CapID:       entry.ID,
				CapName:     entry.Name,
				Category:    entry.Category,
				MatchSource: "scraped",
			})
		}
	}
	return out
}

// HasUndeclaredWrapperCaps reports whether the manifest contains any llm_execution
// capability with no declared endpoints. When true, reconciliation cannot attribute
// egress to a specific wrapper's gateway and emits wrapper_gateway_undeclared instead
// of unanalyzed_reach for unmatched traffic (ZZ-1 / D-70).
func HasUndeclaredWrapperCaps(m *manifest.Manifest) bool {
	if m == nil {
		return false
	}
	for _, entry := range m.Capabilities {
		if entry.Category == contracts.CatLLMExecution && len(entry.Endpoints) == 0 {
			return true
		}
	}
	return false
}

func hostnamesFromEntry(entry manifest.ManifestEntry) []string {
	var candidates []string
	candidates = append(candidates, entry.Name, entry.Note)

	var found []string
	seen := make(map[string]bool)
	for _, text := range candidates {
		// Strip URL scheme so the regex picks up the host part cleanly.
		text = urlSchemeRe.ReplaceAllString(text, "")
		// Strip path/query fragments (first / after the host)
		if idx := strings.IndexByte(text, '/'); idx != -1 {
			text = text[:idx]
		}
		for _, h := range hostnameRe.FindAllString(text, -1) {
			h = strings.ToLower(h)
			// Skip obviously non-endpoint strings like "layer1_ast" or file extensions
			if LooksLikeEndpoint(h) && !seen[h] {
				seen[h] = true
				found = append(found, h)
			}
		}
	}
	return found
}

// LooksLikeEndpoint filters out false positives from the hostname regex.
// Exported for use in tests.
func LooksLikeEndpoint(h string) bool {
	// Reject single-label names (no dot → not a hostname)
	if !strings.Contains(h, ".") {
		return false
	}
	// Reject common file extensions that aren't hostnames
	for _, ext := range []string{".go", ".py", ".js", ".ts", ".yaml", ".json", ".toml", ".txt", ".mod"} {
		if strings.HasSuffix(h, ext) {
			return false
		}
	}
	// Reject dotted-decimal version strings (e.g. "1.2.3", "v1.0.0") where
	// every dot-separated label is purely numeric (after stripping a leading "v").
	// We do NOT reject hostnames that merely start with a digit, such as
	// "1.api.example.com" or "0xdata.io" — only reject when ALL labels are numeric.
	parts := strings.Split(h, ".")
	allNumeric := true
	for _, p := range parts {
		stripped := strings.TrimLeft(p, "v")
		if stripped == "" {
			allNumeric = false
			break
		}
		for _, c := range stripped {
			if c < '0' || c > '9' {
				allNumeric = false
				break
			}
		}
		if !allNumeric {
			break
		}
	}
	if allNumeric {
		return false
	}
	return true
}

// MatchesManifest returns the first ManifestEndpoint that matches the given
// hostname, or nil if no match is found.
// Matching order: exact match → glob match → subdomain suffix match.
func MatchesManifest(hostname string, endpoints []ManifestEndpoint) *ManifestEndpoint {
	if hostname == "" {
		return nil
	}
	hostname = strings.ToLower(hostname)
	for i, ep := range endpoints {
		pat := strings.ToLower(ep.Pattern)
		if pat == hostname {
			return &endpoints[i]
		}
		// Glob: *.stripe.com should match api.stripe.com
		if matched, _ := path.Match(pat, hostname); matched {
			return &endpoints[i]
		}
		// Suffix: "stripe.com" in manifest matches "api.stripe.com" in logs
		if strings.HasSuffix(hostname, "."+pat) {
			return &endpoints[i]
		}
		// Suffix: "api.stripe.com" in manifest covers "api.stripe.com" subdomain
		if strings.HasSuffix(hostname, pat) && strings.HasPrefix(pat, ".") {
			return &endpoints[i]
		}
	}
	return nil
}
