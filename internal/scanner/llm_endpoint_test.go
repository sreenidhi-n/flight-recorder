package scanner_test

import (
	"testing"

	sitter "github.com/smacker/go-tree-sitter"
	"github.com/smacker/go-tree-sitter/golang"
	"github.com/tass-security/tass/internal/scanner"
	"github.com/tass-security/tass/pkg/contracts"
)

// llmHTTPQuery mirrors rules/go/llm_http_client.scm exactly (keep in sync).
// The leading "." anchor restricts @url to the first child of argument_list.
const llmHTTPQuery = `
(call_expression
  function: (selector_expression
    operand: (identifier) @pkg
    field: (field_identifier) @method)
  arguments: (argument_list
    .
    (interpreted_string_literal) @url)
  (#match? @pkg "^http$")
  (#match? @method "^(Get|Post|Put|Delete|Head|Do|PostForm|NewRequest|NewRequestWithContext)$"))
`

func buildLLMHTTPRule(t *testing.T) map[string][]*scanner.Rule {
	t.Helper()
	q, err := sitter.NewQuery([]byte(llmHTTPQuery), golang.GetLanguage())
	if err != nil {
		t.Fatalf("compile llm_http_client query: %v", err)
	}
	rule := &scanner.Rule{
		Query:    q,
		Language: "go",
		Name:     "llm_http_client",
		Meta: scanner.RuleMeta{
			Category:        contracts.CatLLMExecution,
			Name:            "LLM provider API HTTP call",
			Confidence:      0.95,
			CapID:           "llm:http",
			SymbolCapture:   "method",
			EndpointCapture: "url",
		},
	}
	return map[string][]*scanner.Rule{"go": {rule}}
}

func TestLLMHTTPRule_PopulatesEndpoints(t *testing.T) {
	src := []byte(`package main

import "net/http"

func callLLM() {
	http.Get("https://api.openai.com/v1/chat/completions")
}
`)
	s := scanner.NewASTScanner(buildLLMHTTPRule(t))
	caps, err := s.ScanBytes(src, "llm.go", "go")
	if err != nil {
		t.Fatalf("ScanBytes: %v", err)
	}
	if len(caps) != 1 {
		t.Fatalf("got %d caps, want 1", len(caps))
	}
	c := caps[0]
	if c.ID != "ast:go:llm:http:Get" {
		t.Errorf("ID: got %q, want %q", c.ID, "ast:go:llm:http:Get")
	}
	if len(c.Endpoints) != 1 || c.Endpoints[0] != "https://api.openai.com/v1/chat/completions" {
		t.Errorf("Endpoints: got %v, want [https://api.openai.com/v1/chat/completions]", c.Endpoints)
	}
}

func TestLLMHTTPRule_MultipleURLsMergedIntoOneEndpointsList(t *testing.T) {
	src := []byte(`package main

import "net/http"

func callBoth() {
	http.Get("https://api.openai.com/v1")
	http.Get("https://example.com/api")
}
`)
	s := scanner.NewASTScanner(buildLLMHTTPRule(t))
	caps, err := s.ScanBytes(src, "both.go", "go")
	if err != nil {
		t.Fatalf("ScanBytes: %v", err)
	}
	// Both calls use http.Get → same cap ID → merged into one cap with two endpoints.
	if len(caps) != 1 {
		t.Fatalf("got %d caps, want 1 (same method → same ID → merged)", len(caps))
	}
	c := caps[0]
	if len(c.Endpoints) != 2 {
		t.Fatalf("got %d endpoints, want 2", len(c.Endpoints))
	}
}

func TestLLMHTTPRule_NoDuplicateEndpoints(t *testing.T) {
	src := []byte(`package main

import "net/http"

func callSame() {
	http.Post("https://api.openai.com/v1", "application/json", nil)
	http.Post("https://api.openai.com/v1", "text/plain", nil)
}
`)
	s := scanner.NewASTScanner(buildLLMHTTPRule(t))
	caps, err := s.ScanBytes(src, "same.go", "go")
	if err != nil {
		t.Fatalf("ScanBytes: %v", err)
	}
	if len(caps) != 1 {
		t.Fatalf("got %d caps, want 1", len(caps))
	}
	// Same URL used twice → only one endpoint entry (appendStringUniq).
	if len(caps[0].Endpoints) != 1 {
		t.Errorf("got %d endpoints, want 1 (duplicates suppressed)", len(caps[0].Endpoints))
	}
}

func TestLLMHTTPRule_NoEndpointCaptureRuleUnaffected(t *testing.T) {
	// Rules without endpoint_capture should still work — Endpoints stays nil.
	q, err := sitter.NewQuery([]byte(llmHTTPQuery), golang.GetLanguage())
	if err != nil {
		t.Fatalf("compile query: %v", err)
	}
	rule := &scanner.Rule{
		Query:    q,
		Language: "go",
		Name:     "http_client",
		Meta: scanner.RuleMeta{
			Category:      contracts.CatNetworkAccess,
			Name:          "HTTP client outbound request",
			Confidence:    0.95,
			CapID:         "net/http:client",
			SymbolCapture: "method",
			// EndpointCapture intentionally empty
		},
	}
	s := scanner.NewASTScanner(map[string][]*scanner.Rule{"go": {rule}})
	src := []byte(`package main
import "net/http"
func f() { http.Get("https://example.com") }
`)
	caps, err := s.ScanBytes(src, "f.go", "go")
	if err != nil {
		t.Fatalf("ScanBytes: %v", err)
	}
	if len(caps) != 1 {
		t.Fatalf("got %d caps, want 1", len(caps))
	}
	if len(caps[0].Endpoints) != 0 {
		t.Errorf("Endpoints: got %v, want nil (no endpoint_capture)", caps[0].Endpoints)
	}
}
