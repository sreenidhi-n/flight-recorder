// Package contract implements tass.contract.yaml loading and enforcement.
// A contract defines what capabilities a service is allowed to have.
// Violations are hard blocks — they cannot be resolved via confirm/revert;
// only by editing tass.contract.yaml itself.
package contract

import (
	"fmt"
	"path"
	"strings"

	"github.com/tass-security/tass/pkg/contracts"
	"gopkg.in/yaml.v3"
)

// matchGlob matches pattern against text where '*' matches any sequence of
// characters, including ':' (unlike path.Match which treats '/' specially).
// Use this for capability ID patterns like "boto3:*" or "net/http:client:*".
// path.Match is still used for patterns that contain '/' and are clearly
// URL hostname patterns — for those, '*' should not cross '/' boundaries.
func matchGlob(pattern, text string) bool {
	// Fast path: no wildcard.
	if !strings.Contains(pattern, "*") {
		return pattern == text
	}
	// If the pattern contains '/' but not ':', delegate to path.Match which
	// has correct slash-aware semantics for URL hostname glob matching.
	if strings.Contains(pattern, "/") && !strings.Contains(pattern, ":") {
		matched, _ := path.Match(pattern, text)
		return matched
	}
	// Hand-rolled glob: '*' matches any sequence (including ':' and '/').
	// Implements the classic DP-based wildcard match iteratively.
	p, t := []rune(pattern), []rune(text)
	pi, ti := 0, 0
	starIdx, match := -1, 0
	for ti < len(t) {
		if pi < len(p) && (p[pi] == '?' || p[pi] == t[ti]) {
			pi++
			ti++
		} else if pi < len(p) && p[pi] == '*' {
			starIdx = pi
			match = ti
			pi++
		} else if starIdx != -1 {
			pi = starIdx + 1
			match++
			ti = match
		} else {
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

// Enforcement controls which conditions block a PR merge.
// contract_violation is always active and is NOT read from this struct —
// listing it in block_on would imply it is optional, which it is not (L-1/D-6).
type Enforcement struct {
	BlockOn []string `yaml:"block_on"`
}

// LLMWrapper pairs an internal LLM wrapper module with its declared gateway host.
// Module is a Go import-path pattern (glob-matched against dep cap IDs/names).
// Gateway is the optional hostname the wrapper routes to; when set, ClassifyWrapperDeps
// populates Endpoints[] on the reclassified dep cap so T-9 reconciliation produces
// a normal explicit match rather than unanalyzed_reach (D-11 / YY-1 fix).
type LLMWrapper struct {
	Module  string `yaml:"module"`
	Gateway string `yaml:"gateway,omitempty"`
}

// Contract is the parsed tass.contract.yaml at a repo root.
type Contract struct {
	Version     int                 `yaml:"version"`
	Service     string              `yaml:"service"`
	Allowed     map[string][]string `yaml:"allowed"`     // category → allowed endpoint patterns
	Forbidden   map[string][]string `yaml:"forbidden"`   // category → patterns ("*" = all)
	Limits      map[string]int      `yaml:"limits"`      // category → max count of novel caps
	Enforcement Enforcement         `yaml:"enforcement"` // merge-blocking policy

	// LLMEgress lists hostname glob patterns for LLM provider endpoints beyond the
	// built-in defaults (D-11 / T-8). Matched against the hostname portion of URL
	// literals captured at http.Get/Post/… call sites.
	LLMEgress []string `yaml:"llm_egress"`
	// InternalLLMWrappers lists internal LLM wrapper modules and their declared
	// gateway hosts. Module patterns drive dep-cap reclassification; Gateway
	// populates Endpoints[] so T-9 reconciliation matches normally (D-11 / YY-1).
	InternalLLMWrappers []LLMWrapper `yaml:"internal_llm_wrappers"`
}

// defaultLLMHosts is the built-in list of known LLM provider API hostnames.
// These are checked by IsLLMEndpoint before any contract-supplied patterns.
var defaultLLMHosts = []string{
	"api.openai.com",
	"api.anthropic.com",
	"generativelanguage.googleapis.com",
	"api.cohere.ai",
	"api.mistral.ai",
	"bedrock.amazonaws.com",
	"openrouter.ai",
	"api.together.ai",
	"api.replicate.com",
	"api.groq.com",
	"api.perplexity.ai",
	"inference.huggingface.co",
}

// llmCapIDPrefix is the capability ID prefix produced by the llm_http_client rule.
// ClassifyLLMCaps uses this to identify which caps need endpoint classification.
const llmCapIDPrefix = "ast:go:llm:http:"

// hostFromEndpoint extracts the hostname from a URL string captured from source code.
// Strips the scheme (https:// / http://) and cuts at the first "/" so that both
// "https://api.openai.com/v1" and "api.openai.com" produce "api.openai.com".
func hostFromEndpoint(ep string) string {
	s := ep
	if after, ok := strings.CutPrefix(s, "https://"); ok {
		s = after
	} else if after, ok := strings.CutPrefix(s, "http://"); ok {
		s = after
	}
	if idx := strings.Index(s, "/"); idx >= 0 {
		s = s[:idx]
	}
	return s
}

// IsLLMEndpoint reports whether ep is an LLM provider endpoint — either a known
// built-in provider or one declared in the contract's llm_egress list.
// A nil receiver checks built-in defaults only.
// ep may be a full URL ("https://api.openai.com/v1") or a bare hostname;
// only the hostname portion is matched against patterns.
//
// Note: internal_llm_wrappers entries are NOT checked here. Wrapper detection is
// module-path-based (ClassifyWrapperDeps), not URL-hostname-based — a wrapper call
// has no URL literal at its call site by definition.
func (c *Contract) IsLLMEndpoint(ep string) bool {
	host := hostFromEndpoint(ep)
	for _, h := range defaultLLMHosts {
		if host == h {
			return true
		}
	}
	if c == nil {
		return false
	}
	for _, pattern := range c.LLMEgress {
		if matchGlob(pattern, host) {
			return true
		}
	}
	return false
}

// ClassifyWrapperDeps reclassifies Layer 0 dependency capabilities whose name or ID
// matches any internal_llm_wrappers module pattern in the contract, marking them as
// llm_execution capabilities. This surfaces internal LLM wrapper modules in the CBOM
// even when no URL literal appears at the call site in the scanned code (D-11 / T-8).
//
// When the matched wrapper declares a Gateway host, Endpoints[] is populated with
// that host so T-9 reconciliation produces a normal explicit match rather than
// unanalyzed_reach (YY-1 fix). Without a declared gateway, Endpoints stays empty
// and the operator should either add a gateway or rely on runtime observation.
//
// Call this after ClassifyLLMCaps in the pipeline (D-11 / T-8).
func ClassifyWrapperDeps(caps []contracts.Capability, c *Contract) []contracts.Capability {
	if c == nil || len(c.InternalLLMWrappers) == 0 {
		return caps
	}
	result := make([]contracts.Capability, len(caps))
	copy(result, caps)
	for i := range result {
		if result[i].Source != contracts.LayerDependency {
			continue
		}
		if result[i].Category == contracts.CatLLMExecution {
			continue // already classified (e.g. a dep that also has a URL)
		}
		for _, w := range c.InternalLLMWrappers {
			if matchesAny(result[i], []string{w.Module}) {
				result[i].Category = contracts.CatLLMExecution
				if w.Gateway != "" {
					result[i].Endpoints = []string{w.Gateway}
				}
				break
			}
		}
	}
	return result
}

// ClassifyLLMCaps filters capabilities produced by the llm_http_client rule,
// retaining only those whose Endpoints contain at least one LLM provider URL.
// Capabilities from all other rules are passed through unchanged.
//
// Call this after ScanRemote / ScanBytes and before storing or checking caps.
// The http_client rule independently captures non-LLM HTTP calls as network_access,
// so dropping a non-LLM cap here loses no information (D-11 / T-8).
func ClassifyLLMCaps(caps []contracts.Capability, c *Contract) []contracts.Capability {
	result := make([]contracts.Capability, 0, len(caps))
	for _, cap := range caps {
		if !strings.HasPrefix(cap.ID, llmCapIDPrefix) {
			result = append(result, cap)
			continue
		}
		// llm_http_client cap — keep only if at least one endpoint is an LLM provider.
		for _, ep := range cap.Endpoints {
			if c.IsLLMEndpoint(ep) {
				result = append(result, cap)
				break
			}
		}
	}
	return result
}

// ViolationRule identifies which contract rule was broken.
type ViolationRule string

const (
	RuleForbidden    ViolationRule = "forbidden"
	RuleNotInAllowed ViolationRule = "not_in_allowed"
	RuleLimitExceeded ViolationRule = "limit_exceeded"
)

// Violation is one contract breach found during a scan.
// For limit_exceeded violations, Capability is zero-value (the limit applies
// to the whole category, not a single capability).
type Violation struct {
	Capability contracts.Capability
	Rule       ViolationRule
	Reason     string
}

// Load parses a tass.contract.yaml file.
// Returns (nil, nil) for empty input — callers should treat nil contract as no-op.
func Load(data []byte) (*Contract, error) {
	if len(data) == 0 {
		return nil, nil
	}
	var c Contract
	if err := yaml.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("parse tass.contract.yaml: %w", err)
	}
	return &c, nil
}

// BlocksOnNovelCap reports whether the contract opts in to blocking PR merges
// when novel capabilities are detected without a contract violation.
//
// Only "novel_capability" is meaningful in block_on. "contract_violation" is
// intentionally never read here — violations block unconditionally regardless
// of what block_on contains, so listing it would imply the policy is optional
// when it is not (L-1 / D-6: "always active, not removable").
func (c *Contract) BlocksOnNovelCap() bool {
	if c == nil {
		return false
	}
	for _, b := range c.Enforcement.BlockOn {
		if b == "novel_capability" {
			return true
		}
	}
	return false
}

// Check evaluates all capabilities against the contract rules and returns
// any violations. Does not modify the input slice.
//
// Rule evaluation order:
//  1. forbidden — if category is in Forbidden and the capability matches any pattern → violation
//  2. not_in_allowed — if category is in Allowed and the capability matches no allowed pattern → violation
//  3. limit_exceeded — if novel count for a category exceeds its limit → violation
func (c *Contract) Check(caps []contracts.Capability) []Violation {
	if c == nil {
		return nil
	}
	var violations []Violation
	catCount := make(map[string]int, len(caps))

	for _, cap := range caps {
		cat := string(cap.Category)
		catCount[cat]++

		// Rule 1: forbidden
		if patterns, ok := c.Forbidden[cat]; ok && matchesAny(cap, patterns) {
			violations = append(violations, Violation{
				Capability: cap,
				Rule:       RuleForbidden,
				Reason:     fmt.Sprintf("category %q is forbidden by contract (matched forbidden rule)", cat),
			})
			continue // no point checking allowed if already forbidden
		}

		// Rule 2: not_in_allowed
		if patterns, ok := c.Allowed[cat]; ok && !matchesAny(cap, patterns) {
			violations = append(violations, Violation{
				Capability: cap,
				Rule:       RuleNotInAllowed,
				Reason:     fmt.Sprintf("capability %q is not in the allowed list for category %q", cap.Name, cat),
			})
		}
	}

	// Rule 3: limit_exceeded (category-level, not per-capability)
	for cat, limit := range c.Limits {
		if count := catCount[cat]; count > limit {
			violations = append(violations, Violation{
				Rule:   RuleLimitExceeded,
				Reason: fmt.Sprintf("category %q has %d novel capabilities, contract limit is %d", cat, count, limit),
			})
		}
	}

	return violations
}

// ViolatedIDs returns a set of capability IDs that have individual violations
// (forbidden or not_in_allowed). limit_exceeded violations are excluded since
// they apply to a category, not a specific capability.
func ViolatedIDs(violations []Violation) map[string]string {
	m := make(map[string]string)
	for _, v := range violations {
		if v.Rule == RuleForbidden || v.Rule == RuleNotInAllowed {
			m[v.Capability.ID] = v.Reason
		}
	}
	return m
}

// matchesAny returns true if the capability matches any of the given patterns.
// Pattern semantics:
//   - "*" matches everything
//   - glob patterns (path.Match syntax) matched against capability name, ID,
//     and each whitespace/punctuation token within the raw evidence
//   - substring match as a fallback
func matchesAny(cap contracts.Capability, patterns []string) bool {
	for _, pattern := range patterns {
		p := strings.TrimSpace(pattern)
		if p == "" {
			continue
		}
		if p == "*" {
			return true
		}
		pl := strings.ToLower(p)
		targets := []string{
			strings.ToLower(cap.Name),
			strings.ToLower(cap.ID),
			strings.ToLower(cap.RawEvidence),
		}
		for _, t := range targets {
			if t == "" {
				continue
			}
			// Glob match on full target string — uses matchGlob so '*' crosses ':'.
			if matchGlob(pl, t) {
				return true
			}
			// Glob match on individual tokens within the target — allows patterns
			// like "*.stripe.com" to match "api.stripe.com" inside a longer string
			// such as "http.Post(api.stripe.com/v1/charges)".
			for _, tok := range tokenize(t) {
				if matchGlob(pl, tok) {
					return true
				}
			}
			// Substring match — useful for simple endpoint names
			if strings.Contains(t, pl) {
				return true
			}
		}
	}
	return false
}

// tokenize splits s on common URL/code delimiters to extract meaningful tokens
// for glob matching.
func tokenize(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool {
		return r == '/' || r == '(' || r == ')' || r == ':' || r == ' ' ||
			r == '"' || r == '\'' || r == ',' || r == ';'
	})
}
