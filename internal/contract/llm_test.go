package contract_test

import (
	"strings"
	"testing"

	"github.com/tass-security/tass/internal/contract"
	"github.com/tass-security/tass/pkg/contracts"
)

// llmCap builds a minimal llm_http_client capability with the given endpoints.
func llmCap(endpoints ...string) contracts.Capability {
	return contracts.Capability{
		ID:        "ast:go:llm:http:Get",
		Category:  contracts.CatLLMExecution,
		Endpoints: endpoints,
	}
}

// otherCap builds a non-llm capability.
func otherCap() contracts.Capability {
	return contracts.Capability{
		ID:       "ast:go:net/http:client:Get",
		Category: contracts.CatNetworkAccess,
	}
}

// --- IsLLMEndpoint ---

func TestIsLLMEndpoint_BuiltinDefaults(t *testing.T) {
	cases := []struct {
		ep   string
		want bool
	}{
		{"https://api.openai.com/v1/chat/completions", true},
		{"https://api.anthropic.com/v1/messages", true},
		{"https://generativelanguage.googleapis.com/v1/models", true},
		{"https://api.cohere.ai/v1/generate", true},
		{"https://api.mistral.ai/v1/chat", true},
		{"https://bedrock.amazonaws.com/model/invoke", true},
		{"https://openrouter.ai/api/v1", true},
		{"https://api.together.ai/v1", true},
		{"https://api.replicate.com/v1", true},
		{"https://api.groq.com/openai/v1", true},
		{"https://api.perplexity.ai/chat/completions", true},
		{"https://inference.huggingface.co/models", true},
		{"https://example.com/api", false},
		{"https://internal.company.com/llm", false},
		{"api.openai.com/v1", true}, // without scheme
	}
	var c *contract.Contract // nil → built-in defaults only
	for _, tc := range cases {
		got := c.IsLLMEndpoint(tc.ep)
		if got != tc.want {
			t.Errorf("IsLLMEndpoint(%q): got %v, want %v", tc.ep, got, tc.want)
		}
	}
}

func TestIsLLMEndpoint_ContractLLMEgress(t *testing.T) {
	c := &contract.Contract{
		LLMEgress: []string{"llm-gateway.internal.company.com"},
	}
	if !c.IsLLMEndpoint("https://llm-gateway.internal.company.com/v1") {
		t.Error("llm_egress pattern not matched")
	}
	if c.IsLLMEndpoint("https://other.internal.company.com/api") {
		t.Error("non-matching pattern matched")
	}
}

func TestIsLLMEndpoint_GlobPattern(t *testing.T) {
	c := &contract.Contract{
		LLMEgress: []string{"*.llm.company.com"},
	}
	if !c.IsLLMEndpoint("https://prod.llm.company.com/v1") {
		t.Error("glob pattern not matched")
	}
	if c.IsLLMEndpoint("https://prod.api.company.com/v1") {
		t.Error("glob pattern incorrectly matched non-LLM host")
	}
}

func TestIsLLMEndpoint_NilContract_FallsBackToDefaults(t *testing.T) {
	var c *contract.Contract
	if !c.IsLLMEndpoint("https://api.openai.com/v1") {
		t.Error("nil contract should still match built-in defaults")
	}
	if c.IsLLMEndpoint("https://internal.company.com") {
		t.Error("nil contract should not match custom patterns")
	}
}

// TestIsLLMEndpoint_InternalLLMWrappers_NotChecked verifies that internal_llm_wrappers
// module patterns do NOT influence IsLLMEndpoint — wrapper detection is module-path-based
// (ClassifyWrapperDeps), not URL-hostname-based (YY-2 fix).
func TestIsLLMEndpoint_InternalLLMWrappers_NotChecked(t *testing.T) {
	c := &contract.Contract{
		InternalLLMWrappers: []contract.LLMWrapper{
			{Module: "corp/ai/llmclient", Gateway: "llm-gateway.internal.corp"},
		},
	}
	// The gateway hostname must NOT be matched by IsLLMEndpoint — it's not in LLMEgress.
	// T-9 reconciliation handles it via Endpoints[] populated by ClassifyWrapperDeps.
	if c.IsLLMEndpoint("https://llm-gateway.internal.corp/v1") {
		t.Error("internal_llm_wrappers gateway should not be checked by IsLLMEndpoint; add to llm_egress instead")
	}
}

// --- ClassifyLLMCaps ---

func TestClassifyLLMCaps_KeepsLLMEndpointCap(t *testing.T) {
	caps := []contracts.Capability{
		llmCap("https://api.openai.com/v1/chat"),
	}
	got := contract.ClassifyLLMCaps(caps, nil)
	if len(got) != 1 {
		t.Fatalf("got %d caps, want 1", len(got))
	}
}

func TestClassifyLLMCaps_DropsNonLLMEndpointCap(t *testing.T) {
	caps := []contracts.Capability{
		llmCap("https://example.com/api"),
	}
	got := contract.ClassifyLLMCaps(caps, nil)
	if len(got) != 0 {
		t.Fatalf("got %d caps, want 0 (non-LLM endpoint should be dropped)", len(got))
	}
}

func TestClassifyLLMCaps_DropsCapWithNoEndpoints(t *testing.T) {
	caps := []contracts.Capability{
		llmCap(), // no endpoints
	}
	got := contract.ClassifyLLMCaps(caps, nil)
	if len(got) != 0 {
		t.Fatalf("got %d caps, want 0 (no endpoints = no LLM match)", len(got))
	}
}

func TestClassifyLLMCaps_KeepsCapIfAnyEndpointIsLLM(t *testing.T) {
	// Same http.Get method called with both a non-LLM URL and an LLM URL in the
	// same file — scanner merges them into one cap with two endpoints.
	caps := []contracts.Capability{
		llmCap("https://example.com", "https://api.anthropic.com/v1"),
	}
	got := contract.ClassifyLLMCaps(caps, nil)
	if len(got) != 1 {
		t.Fatalf("got %d caps, want 1 (any LLM endpoint qualifies the cap)", len(got))
	}
}

func TestClassifyLLMCaps_PassesThroughNonLLMRuleCaps(t *testing.T) {
	caps := []contracts.Capability{
		otherCap(),
		llmCap("https://api.openai.com/v1"),
	}
	got := contract.ClassifyLLMCaps(caps, nil)
	if len(got) != 2 {
		t.Fatalf("got %d caps, want 2 (network_access cap must not be filtered)", len(got))
	}
	if !strings.HasPrefix(got[0].ID, "ast:go:net/http:") {
		t.Errorf("first cap should be non-LLM, got %q", got[0].ID)
	}
}

func TestClassifyLLMCaps_ContractExtension(t *testing.T) {
	// LLM egress gateway — URL literals at call sites route here, classified via IsLLMEndpoint.
	c := &contract.Contract{
		LLMEgress: []string{"llm.internal.company.com"},
	}
	caps := []contracts.Capability{
		llmCap("https://llm.internal.company.com/v1/completions"),
	}
	got := contract.ClassifyLLMCaps(caps, c)
	if len(got) != 1 {
		t.Fatalf("got %d caps, want 1 (llm_egress pattern should match)", len(got))
	}
}

func TestClassifyLLMCaps_EmptyInput(t *testing.T) {
	got := contract.ClassifyLLMCaps(nil, nil)
	if len(got) != 0 {
		t.Fatalf("got %d caps for nil input, want 0", len(got))
	}
}

// --- ClassifyWrapperDeps ---

// depCap builds a Layer 0 dep capability with the given module path.
func depCap(modulePath string) contracts.Capability {
	return contracts.Capability{
		ID:       "dep:go:" + modulePath,
		Name:     modulePath,
		Category: contracts.CatExternalDep,
		Source:   contracts.LayerDependency,
	}
}

func TestClassifyWrapperDeps_ReclassifiesMatchingDepCap(t *testing.T) {
	c := &contract.Contract{
		InternalLLMWrappers: []contract.LLMWrapper{
			{Module: "corp/ai/llmclient"},
		},
	}
	caps := []contracts.Capability{
		depCap("corp/ai/llmclient"),
	}
	got := contract.ClassifyWrapperDeps(caps, c)
	if len(got) != 1 {
		t.Fatalf("got %d caps, want 1", len(got))
	}
	if got[0].Category != contracts.CatLLMExecution {
		t.Errorf("Category: got %q, want llm_execution", got[0].Category)
	}
}

func TestClassifyWrapperDeps_DoesNotTouchNonMatchingDep(t *testing.T) {
	c := &contract.Contract{
		InternalLLMWrappers: []contract.LLMWrapper{
			{Module: "corp/ai/llmclient"},
		},
	}
	caps := []contracts.Capability{
		depCap("github.com/some/other/package"),
	}
	got := contract.ClassifyWrapperDeps(caps, c)
	if got[0].Category != contracts.CatExternalDep {
		t.Errorf("Category: got %q, want external_dependency (should not be reclassified)", got[0].Category)
	}
}

func TestClassifyWrapperDeps_DoesNotTouchASTCaps(t *testing.T) {
	c := &contract.Contract{
		InternalLLMWrappers: []contract.LLMWrapper{
			{Module: "corp/ai/llmclient"},
		},
	}
	// An AST cap whose name contains "corp/ai/llmclient" — should NOT be reclassified
	// (only Layer 0 deps are candidates; AST caps already have their category from the rule).
	astCap := contracts.Capability{
		ID:       "ast:go:net/http:client:Get",
		Name:     "corp/ai/llmclient HTTP client outbound request (Get)",
		Category: contracts.CatNetworkAccess,
		Source:   contracts.LayerAST,
	}
	got := contract.ClassifyWrapperDeps([]contracts.Capability{astCap}, c)
	if got[0].Category != contracts.CatNetworkAccess {
		t.Errorf("Category: got %q, want network_access (AST caps should not be touched)", got[0].Category)
	}
}

func TestClassifyWrapperDeps_SkipsAlreadyClassifiedLLMCap(t *testing.T) {
	c := &contract.Contract{
		InternalLLMWrappers: []contract.LLMWrapper{
			{Module: "corp/ai/llmclient"},
		},
	}
	// A dep cap already classified as llm_execution (e.g., a known SDK dep).
	alreadyLLM := contracts.Capability{
		ID:       "dep:go:corp/ai/llmclient",
		Name:     "corp/ai/llmclient",
		Category: contracts.CatLLMExecution,
		Source:   contracts.LayerDependency,
	}
	got := contract.ClassifyWrapperDeps([]contracts.Capability{alreadyLLM}, c)
	if got[0].Category != contracts.CatLLMExecution {
		t.Errorf("Category changed: got %q (should be unchanged)", got[0].Category)
	}
}

func TestClassifyWrapperDeps_NilContract_Passthrough(t *testing.T) {
	caps := []contracts.Capability{depCap("corp/ai/llmclient")}
	got := contract.ClassifyWrapperDeps(caps, nil)
	if got[0].Category != contracts.CatExternalDep {
		t.Errorf("Category: got %q, want external_dependency (nil contract = no-op)", got[0].Category)
	}
}

func TestClassifyWrapperDeps_GlobPatternMatch(t *testing.T) {
	c := &contract.Contract{
		InternalLLMWrappers: []contract.LLMWrapper{
			{Module: "corp/ai/*"},
		},
	}
	caps := []contracts.Capability{
		depCap("corp/ai/llmclient"),
		depCap("corp/ai/embeddingclient"),
		depCap("corp/data/dbclient"), // should NOT match
	}
	got := contract.ClassifyWrapperDeps(caps, c)
	if got[0].Category != contracts.CatLLMExecution {
		t.Errorf("corp/ai/llmclient: got %q, want llm_execution", got[0].Category)
	}
	if got[1].Category != contracts.CatLLMExecution {
		t.Errorf("corp/ai/embeddingclient: got %q, want llm_execution", got[1].Category)
	}
	if got[2].Category != contracts.CatExternalDep {
		t.Errorf("corp/data/dbclient: got %q, want external_dependency", got[2].Category)
	}
}

// TestClassifyWrapperDeps_GatewayPopulatesEndpoints verifies that when a wrapper entry
// declares a Gateway, ClassifyWrapperDeps populates Endpoints[] on the reclassified cap
// so T-9 reconciliation produces a normal explicit match (YY-1 fix).
func TestClassifyWrapperDeps_GatewayPopulatesEndpoints(t *testing.T) {
	c := &contract.Contract{
		InternalLLMWrappers: []contract.LLMWrapper{
			{Module: "corp/ai/llmclient", Gateway: "llm-gateway.internal.corp"},
		},
	}
	caps := []contracts.Capability{
		depCap("corp/ai/llmclient"),
	}
	got := contract.ClassifyWrapperDeps(caps, c)
	if got[0].Category != contracts.CatLLMExecution {
		t.Errorf("Category: got %q, want llm_execution", got[0].Category)
	}
	if len(got[0].Endpoints) != 1 || got[0].Endpoints[0] != "llm-gateway.internal.corp" {
		t.Errorf("Endpoints: got %v, want [llm-gateway.internal.corp]", got[0].Endpoints)
	}
}

// TestClassifyWrapperDeps_NoGateway_EmptyEndpoints verifies that a wrapper entry with
// no Gateway leaves Endpoints empty — operator must add a gateway or accept that T-9
// will see a dep cap with no endpoint to reconcile against.
func TestClassifyWrapperDeps_NoGateway_EmptyEndpoints(t *testing.T) {
	c := &contract.Contract{
		InternalLLMWrappers: []contract.LLMWrapper{
			{Module: "corp/ai/llmclient"}, // no Gateway
		},
	}
	caps := []contracts.Capability{
		depCap("corp/ai/llmclient"),
	}
	got := contract.ClassifyWrapperDeps(caps, c)
	if got[0].Category != contracts.CatLLMExecution {
		t.Errorf("Category: got %q, want llm_execution", got[0].Category)
	}
	if len(got[0].Endpoints) != 0 {
		t.Errorf("Endpoints: got %v, want empty (no gateway declared)", got[0].Endpoints)
	}
}
