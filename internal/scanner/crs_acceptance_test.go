package scanner_test

import (
	"testing"

	"github.com/tass-security/tass/internal/scanner"
	"github.com/tass-security/tass/pkg/contracts"
)

// TestCRS_RevertedPresent_UnchangedCap_TouchedFile verifies that
// AllHeadCapabilities contains capabilities that are present at HEAD but were
// subtracted by AP-1 base-diffing (i.e., they exist in the base and are therefore
// absent from Capabilities — the novel-only diff set).
//
// Scenario:
//   - go.mod HEAD has gin (which is also in base) + stripe (new)
//   - go.mod BASE has gin only
//
// Expected:
//   - cs.Capabilities == [stripe]           (only the novel dep)
//   - cs.AllHeadCapabilities contains both gin AND stripe
//
// This proves that AllHeadCapabilities is the full head set, not just the diff —
// enabling CRS to record gin as "still present" even though it is not novel.
func TestCRS_RevertedPresent_UnchangedCap_TouchedFile(t *testing.T) {
	s := scanner.New(scanner.DefaultRegistry, nil) // Layer 1 disabled for clarity

	goModHead := []byte(`module github.com/example/app

go 1.22

require (
	github.com/gin-gonic/gin v1.9.1
	github.com/stripe/stripe-go/v76 v76.0.0
)
`)
	goModBase := []byte(`module github.com/example/app

go 1.22

require github.com/gin-gonic/gin v1.9.1
`)

	headFiles := map[string][]byte{"go.mod": goModHead}
	baseDeps := map[string][]byte{"go.mod": goModBase}

	cs, err := s.ScanRemote(headFiles, baseDeps, nil, nil)
	if err != nil {
		t.Fatalf("ScanRemote: %v", err)
	}

	// Capabilities (diff set) should contain only stripe — gin was in base.
	if len(cs.Capabilities) != 1 {
		t.Fatalf("Capabilities: expected 1 novel cap (stripe), got %d: %v",
			len(cs.Capabilities), cs.Capabilities)
	}
	if cs.Capabilities[0].Category != contracts.CatExternalDep {
		t.Errorf("novel cap category: got %q, want %q",
			cs.Capabilities[0].Category, contracts.CatExternalDep)
	}
	// Verify the single novel cap is stripe (not gin).
	novelID := cs.Capabilities[0].ID
	if novelID == "" {
		t.Fatal("novel capability has empty ID")
	}
	containsStripe := false
	for _, word := range []string{"stripe"} {
		if contains(novelID, word) {
			containsStripe = true
		}
	}
	if !containsStripe {
		t.Errorf("expected novel cap to be stripe, got ID=%q", novelID)
	}

	// AllHeadCapabilities must contain BOTH gin and stripe.
	if len(cs.AllHeadCapabilities) < 2 {
		t.Fatalf("AllHeadCapabilities: expected at least 2 (gin + stripe), got %d: %v",
			len(cs.AllHeadCapabilities), cs.AllHeadCapabilities)
	}

	allHeadIDs := make(map[string]bool, len(cs.AllHeadCapabilities))
	for _, c := range cs.AllHeadCapabilities {
		allHeadIDs[c.ID] = true
	}

	// Stripe must appear in AllHeadCapabilities.
	stripeInAll := false
	ginInAll := false
	for id := range allHeadIDs {
		if contains(id, "stripe") {
			stripeInAll = true
		}
		if contains(id, "gin") {
			ginInAll = true
		}
	}
	if !stripeInAll {
		t.Errorf("AllHeadCapabilities missing stripe; got IDs: %v", keysOf(allHeadIDs))
	}
	// gin is present at HEAD (only absent from the diff) — must be in AllHeadCapabilities.
	if !ginInAll {
		t.Errorf("AllHeadCapabilities missing gin (pre-existing dep still at head); got IDs: %v",
			keysOf(allHeadIDs))
	}

	// The diff set (Capabilities) must NOT contain gin.
	for _, c := range cs.Capabilities {
		if contains(c.ID, "gin") {
			t.Errorf("Capabilities (diff set) should not contain gin (it was in base), got ID=%q", c.ID)
		}
	}
}

// TestCRS_AllHeadCaps_PopulatedEvenWithNoDiff verifies that AllHeadCapabilities
// is non-empty even when there are zero novel capabilities (all deps existed in base).
func TestCRS_AllHeadCaps_PopulatedEvenWithNoDiff(t *testing.T) {
	s := scanner.New(scanner.DefaultRegistry, nil)

	goMod := []byte(`module github.com/example/app

go 1.22

require github.com/gin-gonic/gin v1.9.1
`)

	// Same content at head and base → zero novel deps.
	headFiles := map[string][]byte{"go.mod": goMod}
	baseDeps := map[string][]byte{"go.mod": goMod}

	cs, err := s.ScanRemote(headFiles, baseDeps, nil, nil)
	if err != nil {
		t.Fatalf("ScanRemote: %v", err)
	}

	if len(cs.Capabilities) != 0 {
		t.Errorf("expected 0 novel caps (no diff), got %d", len(cs.Capabilities))
	}
	if len(cs.AllHeadCapabilities) == 0 {
		t.Errorf("AllHeadCapabilities should be non-empty even with no diff (gin is at HEAD)")
	}
}

// --- helpers ---

func contains(s, substr string) bool {
	return len(s) >= len(substr) && (s == substr || len(substr) == 0 ||
		func() bool {
			for i := 0; i <= len(s)-len(substr); i++ {
				if s[i:i+len(substr)] == substr {
					return true
				}
			}
			return false
		}())
}

func keysOf(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
