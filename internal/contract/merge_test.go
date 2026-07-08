package contract_test

import (
	"testing"

	"github.com/tass-security/tass/internal/contract"
	"github.com/tass-security/tass/pkg/contracts"
)

// TestGlobalContractMerge asserts that global limits override local limits safely.
func TestGlobalContractMerge(t *testing.T) {
	global := &contract.Contract{
		Version: 1,
		Limits: map[string]int{
			"network_access":    2, // global cap: at most 2 new network calls per PR
			"external_api":      1,
		},
		Forbidden: map[string][]string{
			"privilege_pattern": {"*"},
		},
	}

	local := &contract.Contract{
		Version: 1,
		Service: "my-service",
		Limits: map[string]int{
			"network_access":   10, // local wants 10 — global is stricter at 2
			"database_operation": 5, // only in local — should pass through
		},
		Forbidden: map[string][]string{
			"filesystem_operation": {"../"},
		},
	}

	merged := contract.Merge(global, local)
	if merged == nil {
		t.Fatal("Merge returned nil")
	}

	// Global limit (2) is stricter than local (10) → merged should use 2.
	if merged.Limits["network_access"] != 2 {
		t.Errorf("network_access limit: got %d, want 2 (global stricter)", merged.Limits["network_access"])
	}

	// external_api only in global → should appear in merged.
	if merged.Limits["external_api"] != 1 {
		t.Errorf("external_api limit: got %d, want 1 (from global)", merged.Limits["external_api"])
	}

	// database_operation only in local → should pass through.
	if merged.Limits["database_operation"] != 5 {
		t.Errorf("database_operation limit: got %d, want 5 (from local)", merged.Limits["database_operation"])
	}

	// Forbidden union: both global and local forbidden rules should be present.
	if _, ok := merged.Forbidden["privilege_pattern"]; !ok {
		t.Error("merged Forbidden should contain global 'privilege_pattern' rule")
	}
	if _, ok := merged.Forbidden["filesystem_operation"]; !ok {
		t.Error("merged Forbidden should contain local 'filesystem_operation' rule")
	}

	// Service name comes from local.
	if merged.Service != "my-service" {
		t.Errorf("Service: got %q, want %q", merged.Service, "my-service")
	}
}

// TestGlobalContractMerge_NilGlobal verifies nil global returns local unchanged.
func TestGlobalContractMerge_NilGlobal(t *testing.T) {
	local := &contract.Contract{Service: "svc", Limits: map[string]int{"network_access": 5}}
	merged := contract.Merge(nil, local)
	if merged != local {
		t.Error("nil global: expected local returned unchanged")
	}
}

// TestGlobalContractMerge_NilLocal verifies nil local returns global unchanged.
func TestGlobalContractMerge_NilLocal(t *testing.T) {
	global := &contract.Contract{Service: "org", Limits: map[string]int{"network_access": 1}}
	merged := contract.Merge(global, nil)
	if merged != global {
		t.Error("nil local: expected global returned unchanged")
	}
}

// TestGlobalContractMerge_BothNil verifies both nil returns nil.
func TestGlobalContractMerge_BothNil(t *testing.T) {
	if contract.Merge(nil, nil) != nil {
		t.Error("both nil: expected nil result")
	}
}

// TestGlobalContractMerge_ViolationsRespectMergedLimits verifies that checking
// capabilities against the merged contract uses the stricter limit.
func TestGlobalContractMerge_ViolationsRespectMergedLimits(t *testing.T) {
	global := &contract.Contract{
		Version: 1,
		Limits:  map[string]int{"network_access": 1},
	}
	local := &contract.Contract{
		Version: 1,
		Service: "svc",
		Limits:  map[string]int{"network_access": 10},
	}
	merged := contract.Merge(global, local)

	// Two network_access capabilities — merged limit is 1, so this should violate.
	caps := []contracts.Capability{
		{ID: "ast:go:net/http:client:Get", Category: contracts.CatNetworkAccess},
		{ID: "ast:go:net/http:client:Post", Category: contracts.CatNetworkAccess},
	}
	violations := merged.Check(caps)
	found := false
	for _, v := range violations {
		if v.Rule == contract.RuleLimitExceeded {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected limit_exceeded violation with merged limit=1, got none")
	}
}
