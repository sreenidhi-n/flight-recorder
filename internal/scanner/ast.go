package scanner

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"

	sitter "github.com/smacker/go-tree-sitter"
	"github.com/tass-security/tass/pkg/contracts"
)

// RuleMeta holds the metadata loaded from a .meta.yaml sidecar file.
// It defines the detection rule's semantics: what category it represents,
// a human-readable name, confidence score, and how to construct the capability ID.
type RuleMeta struct {
	// Category maps to a contracts.CapCategory (e.g., "network_access").
	Category contracts.CapCategory `yaml:"category"`
	// Name is a short human-readable description of what this rule detects.
	Name string `yaml:"name"`
	// Confidence is the detection confidence score (0.0–1.0).
	Confidence float64 `yaml:"confidence"`
	// CapID is the prefix used to construct the final capability ID.
	// Final ID formula: ast:{lang}:{cap_id}:{matched_identifier}
	// Example: cap_id "net/http:client" + matched "Post" → ast:go:net/http:client:Post
	CapID string `yaml:"cap_id"`
	// SymbolCapture is the name of the tree-sitter capture that contains the
	// matched symbol (e.g., "method", "func", "callee"). The text of this
	// capture becomes the {matched_identifier} in the capability ID.
	// Every rule MUST define this field — rules without it are rejected at load time.
	SymbolCapture string `yaml:"symbol_capture"`
	// EndpointCapture is the optional name of a tree-sitter capture whose text
	// is added to Capability.Endpoints. Used by rules that capture a URL or
	// hostname literal so downstream classifiers can inspect the target (D-11/T-8).
	// If empty, Endpoints is not populated by the scanner.
	EndpointCapture string `yaml:"endpoint_capture"`
}

// Rule is a compiled, ready-to-execute detection rule.
type Rule struct {
	// Query is the compiled tree-sitter query.
	Query *sitter.Query
	// Meta holds the rule's metadata (category, name, confidence, ID prefix).
	Meta RuleMeta
	// Language is the language this rule targets (e.g., "go", "python", "javascript").
	Language string
	// Name is the rule's filename stem (e.g., "http_client"), used for logging.
	Name string
}

// ASTScanner runs tree-sitter queries against source file content and returns
// detected capabilities. It is the Layer 1 detection engine.
//
// The tree-sitter parser is stateful and cannot be used concurrently, so
// ScanBytes serialises calls via a mutex. For high-throughput use a sync.Pool
// of parsers instead, but the mutex is sufficient for the current workload.
type ASTScanner struct {
	mu     sync.Mutex
	parser *sitter.Parser
	// rules maps language name → list of compiled rules for that language.
	rules map[string][]*Rule
	// RulesHash is a 16-char hex hash of the loaded rule content (J-1/D-26).
	// Used as part of the base capability cache key so that a rule update
	// automatically invalidates cached base capability sets. Empty string when
	// the scanner was constructed directly from a rule map (test code path).
	RulesHash string
}

// NewASTScanner creates an ASTScanner with a pre-built rule map.
// RulesHash is "" — this constructor is used in tests where rules are built
// programmatically and cache invalidation is not required.
// Production code uses NewASTScannerFromDir or NewASTScannerFromFS.
func NewASTScanner(rules map[string][]*Rule) *ASTScanner {
	return &ASTScanner{
		parser: sitter.NewParser(),
		rules:  rules,
	}
}

// ScanBytes is the primary interface — it scans raw file content and returns
// detected capabilities. It works on both local files and content fetched via
// the GitHub API, making it Phase 3 ready without any changes.
//
// content is the raw source file bytes.
// filename is used to populate the capability's Location field.
// lang is the language identifier ("go", "python", "javascript").
func (s *ASTScanner) ScanBytes(content []byte, filename, lang string) ([]contracts.Capability, error) {
	langRules, ok := s.rules[lang]
	if !ok || len(langRules) == 0 {
		return nil, nil
	}

	grammar := grammarForLang(lang)
	if grammar == nil {
		return nil, fmt.Errorf("ast: no grammar registered for language %q", lang)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.parser.SetLanguage(grammar)
	tree, err := s.parser.ParseCtx(context.Background(), nil, content)
	if err != nil {
		return nil, fmt.Errorf("ast: parse %q: %w", filename, err)
	}
	defer tree.Close()

	root := tree.RootNode()
	// capsByID tracks capabilities already emitted in this scan, keyed by base ID.
	// BP-1 fix: instead of emitting duplicate capabilities with a "#N" suffix,
	// we merge all call-site locations into the Locations slice of the first
	// occurrence. This preserves a single reviewable ID per capability type while
	// recording every location where it was detected.
	capsByID := make(map[string]int) // base ID → index in caps slice
	var caps []contracts.Capability

	for _, rule := range langRules {
		cursor := sitter.NewQueryCursor()
		cursor.Exec(rule.Query, root)

		for {
			match, ok := cursor.NextMatch()
			if !ok {
				break
			}

			// go-tree-sitter's NextMatch does not automatically apply #match?/#eq?
			// predicates — FilterPredicates evaluates them against the source bytes.
			match = cursor.FilterPredicates(match, content)
			if len(match.Captures) == 0 {
				continue
			}

			// Extract the symbol capture that drives the ID.
			symbol := captureText(match.Captures, rule.Meta.SymbolCapture, rule.Query, content)
			if symbol == "" {
				continue
			}

			baseID := fmt.Sprintf("ast:%s:%s:%s", lang, rule.Meta.CapID, symbol)

			// Use the symbol capture node's position for the location.
			symbolNode := captureNode(match.Captures, rule.Meta.SymbolCapture, rule.Query)
			loc := captureLocation(match.Captures, rule.Meta.SymbolCapture, rule.Query, filename)

			// Enrich RawEvidence with the enclosing function name so reviewers
			// have call-site context without leaving the verify card (BP-2).
			rawEvidence := symbol
			if symbolNode != nil {
				if funcName := enclosingFuncName(symbolNode, content); funcName != "" {
					rawEvidence = symbol + " in func " + funcName
				}
			}

			// Extract endpoint URL for rules that declare endpoint_capture (D-11/T-8).
			var endpoint string
			if rule.Meta.EndpointCapture != "" {
				epText := captureText(match.Captures, rule.Meta.EndpointCapture, rule.Query, content)
				// Strip surrounding double-quotes from the string literal.
				endpoint = strings.Trim(epText, `"`)
			}

			if idx, seen := capsByID[baseID]; seen {
				// BP-1/BP-3: merge additional call-site into the existing capability's
				// Locations slice rather than creating a new capability with a "#N" suffix.
				caps[idx].Locations = append(caps[idx].Locations, loc)
				if endpoint != "" {
					caps[idx].Endpoints = appendStringUniq(caps[idx].Endpoints, endpoint)
				}
			} else {
				// First occurrence: record and emit a new capability.
				capsByID[baseID] = len(caps)
				var endpoints []string
				if endpoint != "" {
					endpoints = []string{endpoint}
				}
				caps = append(caps, contracts.Capability{
					ID:          baseID,
					Name:        fmt.Sprintf("%s (%s)", rule.Meta.Name, symbol),
					Category:    rule.Meta.Category,
					Source:      contracts.LayerAST,
					Location:    loc,
					Locations:   []contracts.CodeLocation{loc},
					Confidence:  rule.Meta.Confidence,
					RawEvidence: rawEvidence,
					Endpoints:   endpoints,
				})
			}
		}
	}

	return caps, nil
}

// ScanFile is a convenience wrapper for local filesystem use.
// For content fetched via the GitHub API, use ScanBytes directly.
func (s *ASTScanner) ScanFile(path, lang string) ([]contracts.Capability, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("ast.ScanFile: read %q: %w", path, err)
	}
	return s.ScanBytes(content, path, lang)
}

// appendStringUniq appends s to ss only if it is not already present.
func appendStringUniq(ss []string, s string) []string {
	if slices.Contains(ss, s) {
		return ss
	}
	return append(ss, s)
}

// captureText returns the source text of the first capture with the given name.
func captureText(captures []sitter.QueryCapture, name string, q *sitter.Query, src []byte) string {
	for _, c := range captures {
		if q.CaptureNameForId(c.Index) == name {
			return c.Node.Content(src)
		}
	}
	return ""
}

// captureNode returns the tree-sitter Node for the first capture with the given name.
func captureNode(captures []sitter.QueryCapture, name string, q *sitter.Query) *sitter.Node {
	for _, c := range captures {
		if q.CaptureNameForId(c.Index) == name {
			return c.Node
		}
	}
	return nil
}

// captureLocation returns a CodeLocation for the first capture with the given name.
func captureLocation(captures []sitter.QueryCapture, name string, q *sitter.Query, filename string) contracts.CodeLocation {
	for _, c := range captures {
		if q.CaptureNameForId(c.Index) == name {
			node := c.Node
			return contracts.CodeLocation{
				File:   filename,
				Line:   int(node.StartPoint().Row) + 1, // tree-sitter rows are 0-indexed
				Column: int(node.StartPoint().Column) + 1,
			}
		}
	}
	return contracts.CodeLocation{File: filename}
}

// enclosingFuncName walks the parent chain of node (up to maxDepth levels)
// looking for a function_declaration or method_declaration node, and returns
// the name identifier's text. Returns empty string for top-level code or when
// no enclosing function is found within the depth limit.
func enclosingFuncName(node *sitter.Node, src []byte) string {
	const maxDepth = 20
	cur := node.Parent()
	for depth := 0; cur != nil && depth < maxDepth; depth++ {
		switch cur.Type() {
		case "function_declaration", "method_declaration",
			"function_definition", // Python
			"function_expression", "arrow_function": // JavaScript
			// The name child has type "identifier" or "field_identifier".
			for i := 0; i < int(cur.ChildCount()); i++ {
				child := cur.Child(i)
				if child.Type() == "identifier" || child.Type() == "field_identifier" {
					name := child.Content(src)
					if name != "" {
						return name
					}
				}
			}
		}
		cur = cur.Parent()
	}
	return ""
}
