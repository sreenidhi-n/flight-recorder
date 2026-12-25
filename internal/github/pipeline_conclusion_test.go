package github

// Tests for T-4: check run conclusion logic and attestation guarantee.
//
// determineConclusion is the pure function that maps scan results to a
// CheckConclusion. Tests in this file use package-internal access so the
// function stays unexported (not part of the package's public API).
//
// Naming follows the user-defined test cases a–g plus three from L-4:
//   a  novel caps, no contract          → success
//   b  novel caps, contract, no violation → success
//   c  contract violation               → failure (policy)
//   d  coverage threshold, no violation → failure (operational)
//   e  block_on: [novel_capability]     → action_required
//   f  no contract file (nil)           → success
//   g  zero caps detected               → success
//   L4-1  attestation: unreviewed cap re-surfaces on next scan
//   L4-2  bypass: block_on: [] / omitted does not disable violation enforcement
//   L4-3  stale SHA threshold           → failure (operational)

import (
	"testing"

	"github.com/tass-security/tass/internal/contract"
	"github.com/tass-security/tass/pkg/contracts"
	"github.com/tass-security/tass/pkg/manifest"
)

// --- determineConclusion unit tests ---

func TestDetermineConclusion_a_NovelNilContract(t *testing.T) {
	// a: novel caps present, no contract file → success (D-6 default)
	got := determineConclusion(3, 0, 0, 0, 5, nil)
	if got != ConclusionSuccess {
		t.Errorf("a: want success, got %q", got)
	}
}

func TestDetermineConclusion_b_NovelContractNoViolation(t *testing.T) {
	// b: novel caps, contract exists but no violation → success
	c := &contract.Contract{Version: 1}
	got := determineConclusion(2, 0, 0, 0, 5, c)
	if got != ConclusionSuccess {
		t.Errorf("b: want success, got %q", got)
	}
}

func TestDetermineConclusion_c_ContractViolation(t *testing.T) {
	// c: contract violation → failure (policy, unconditional)
	got := determineConclusion(1, 2, 0, 0, 5, nil)
	if got != ConclusionFailure {
		t.Errorf("c: want failure, got %q", got)
	}
}

func TestDetermineConclusion_d_CoverageThreshold(t *testing.T) {
	// d: notScanned majority, no violation → failure (operational, D-25)
	// 6 not-scanned out of 10 attempted: 6*2=12 > 10
	got := determineConclusion(0, 0, 0, 6, 10, nil)
	if got != ConclusionFailure {
		t.Errorf("d: want failure, got %q", got)
	}
}

func TestDetermineConclusion_d_CoverageThresholdExact(t *testing.T) {
	// Boundary: exactly 50% does NOT fire (threshold is > 50%, i.e. strict majority)
	// 5 not-scanned out of 10: 5*2=10, which is NOT > 10 → success
	got := determineConclusion(0, 0, 0, 5, 10, nil)
	if got != ConclusionSuccess {
		t.Errorf("d-exact: 50%% not-scanned must not fire, got %q", got)
	}
}

func TestDetermineConclusion_e_BlockOnNovelCap(t *testing.T) {
	// e: block_on: [novel_capability] set, novel caps present → action_required
	c := &contract.Contract{
		Version:     1,
		Enforcement: contract.Enforcement{BlockOn: []string{"novel_capability"}},
	}
	got := determineConclusion(3, 0, 0, 0, 5, c)
	if got != ConclusionActionRequired {
		t.Errorf("e: want action_required, got %q", got)
	}
}

func TestDetermineConclusion_e_BlockOnNovelCap_NoNovelCaps(t *testing.T) {
	// block_on: [novel_capability] with zero novel caps → success (nothing to block)
	c := &contract.Contract{
		Version:     1,
		Enforcement: contract.Enforcement{BlockOn: []string{"novel_capability"}},
	}
	got := determineConclusion(0, 0, 0, 0, 5, c)
	if got != ConclusionSuccess {
		t.Errorf("e-no-caps: want success, got %q", got)
	}
}

func TestDetermineConclusion_f_NilContract(t *testing.T) {
	// f: no contract file at base (nil) → success, no gating
	// First-run experience: nobody resents a gate they authored (D-6).
	got := determineConclusion(5, 0, 0, 0, 10, nil)
	if got != ConclusionSuccess {
		t.Errorf("f: want success for nil contract, got %q", got)
	}
}

func TestDetermineConclusion_g_ZeroCaps(t *testing.T) {
	// g: no caps detected → success
	got := determineConclusion(0, 0, 0, 0, 0, nil)
	if got != ConclusionSuccess {
		t.Errorf("g: want success, got %q", got)
	}
}

// --- L-4 tests ---

// L4-1: Attestation guarantee — an unreviewed novel capability re-surfaces on
// every subsequent scan. Nothing enters the CBOM without a human decision.
// This is the core invariant of Q1: behavior (a), not (b).
func TestAttestationGuarantee_UnreviewedCapStaysNovel(t *testing.T) {
	// Baseline manifest: one confirmed capability, nothing else.
	m := &manifest.Manifest{
		Version: "1",
		Capabilities: []manifest.ManifestEntry{
			{ID: "dep:go:github.com/existing/dep", Status: "confirmed"},
		},
	}

	// Scan result: includes the confirmed cap AND a new novel one.
	detected := contracts.CapabilitySet{
		Capabilities: []contracts.Capability{
			{ID: "dep:go:github.com/existing/dep"},
			{ID: "dep:go:github.com/new/dep"},
		},
	}

	// First scan: new/dep is novel.
	firstScan := manifest.Diff(detected, m)
	if len(firstScan) != 1 || firstScan[0].ID != "dep:go:github.com/new/dep" {
		t.Fatalf("first scan: want [new/dep], got %v", firstScan)
	}

	// Nobody reviews. Manifest is NOT updated (TASS is read-only, I-8).
	// Simulate "next scan" on the same repo by calling Diff again with the
	// same manifest — this is exactly what the pipeline does.
	secondScan := manifest.Diff(detected, m)
	if len(secondScan) != 1 || secondScan[0].ID != "dep:go:github.com/new/dep" {
		t.Errorf("second scan: unreviewed cap must still be novel, got %v", secondScan)
	}

	// A cap that enters the manifest as auto_detected (e.g. via tass init)
	// is also considered known and does NOT re-surface.
	m.Capabilities = append(m.Capabilities, manifest.ManifestEntry{
		ID:     "dep:go:github.com/new/dep",
		Status: "auto_detected",
	})
	afterAutoDetect := manifest.Diff(detected, m)
	if len(afterAutoDetect) != 0 {
		t.Errorf("auto_detected cap must not be novel: got %v", afterAutoDetect)
	}
}

// L4-2: Bypass prevention — contract violations produce failure regardless of
// what block_on contains. An empty or omitted block_on must never disable
// violation enforcement (L-1 / D-6: "always active, not removable").
func TestBypassPrevention_ViolationsAlwaysBlock(t *testing.T) {
	cases := []struct {
		name    string
		blockOn []string
	}{
		{"block_on omitted", nil},
		{"block_on empty", []string{}},
		{"block_on novel_capability only", []string{"novel_capability"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := &contract.Contract{
				Version:     1,
				Enforcement: contract.Enforcement{BlockOn: tc.blockOn},
			}
			// 1 contract violation must always produce failure, regardless of block_on.
			got := determineConclusion(0, 1, 0, 0, 5, c)
			if got != ConclusionFailure {
				t.Errorf("violation with %q: want failure, got %q", tc.name, got)
			}
		})
	}

	// Also verify nil contract with violation still fails (should not happen in
	// practice — violations require a non-nil contract — but the function must be safe).
	if got := determineConclusion(0, 1, 0, 0, 5, nil); got != ConclusionFailure {
		t.Errorf("nil contract with violation: want failure, got %q", got)
	}
}

// L4-3: Stale SHA threshold → operational failure (K-1).
// K-1 landed in T-2; this test ensures the determineConclusion function
// correctly maps the stale SHA count to ConclusionFailure.
func TestStaleSHAThreshold_OperationalFailure(t *testing.T) {
	// 6 stale SHA gaps out of 10 attempted: 6*2=12 > 10 → failure.
	got := determineConclusion(0, 0, 6, 0, 10, nil)
	if got != ConclusionFailure {
		t.Errorf("stale SHA majority: want failure, got %q", got)
	}

	// Stale SHA fires before policy violations (operational takes priority).
	c := &contract.Contract{Version: 1}
	got = determineConclusion(0, 2, 6, 0, 10, c)
	if got != ConclusionFailure {
		t.Errorf("stale SHA + violation: want failure, got %q", got)
	}

	// Below threshold (5*2=10, not > 10) → does not fire.
	got = determineConclusion(0, 0, 5, 0, 10, nil)
	if got != ConclusionSuccess {
		t.Errorf("stale SHA at threshold: must not fire at exactly 50%%, got %q", got)
	}

	// Zero attempted source files → threshold cannot fire (no denominator).
	got = determineConclusion(0, 0, 3, 0, 0, nil)
	if got != ConclusionSuccess {
		t.Errorf("stale SHA with 0 attempted: must not fire, got %q", got)
	}
}

// --- Priority ordering ---

func TestDetermineConclusion_OperationalBeforePolicy(t *testing.T) {
	// Operational failure takes priority over policy violation.
	// When stale SHA fires, the violation is incidental — the scan result
	// is unreliable, so reporting a violation count would be misleading.
	c := &contract.Contract{Version: 1}
	got := determineConclusion(2, 3, 8, 0, 10, c) // stale SHA fires: 8*2=16 > 10
	if got != ConclusionFailure {
		t.Errorf("want failure, got %q", got)
	}
	// (Both stale SHA and violation produce failure; the distinction is in the
	// title, not the conclusion. The title logic in the pipeline checks the
	// threshold first, mirroring this priority order.)
}

func TestDetermineConclusion_PolicyBeforeOptIn(t *testing.T) {
	// Policy violation fires before the opt-in novel_capability gate.
	// Both would produce a blocking outcome, but failure > action_required.
	c := &contract.Contract{
		Version:     1,
		Enforcement: contract.Enforcement{BlockOn: []string{"novel_capability"}},
	}
	got := determineConclusion(2, 1, 0, 0, 5, c) // violation + block_on
	if got != ConclusionFailure {
		t.Errorf("policy before opt-in: want failure, got %q", got)
	}
}

// TestLLMCap_NoFuzzGate_ConcludesSuccess verifies that T-5 removed the
// Dynamic Red-Team gate. An LLM capability with no fuzz test must no longer
// produce action_required — it is treated identically to any other novel cap.
func TestLLMCap_NoFuzzGate_ConcludesSuccess(t *testing.T) {
	// novelCount=1 (an LLM cap), no violations, no block_on → success.
	// Before T-5 this would have produced action_required via the red-team gate.
	got := determineConclusion(1, 0, 0, 0, 5, nil)
	if got != ConclusionSuccess {
		t.Errorf("LLM cap without fuzz gate: want success (T-5), got %q", got)
	}

	// Opt-in block_on still works for novel caps of any category.
	c := &contract.Contract{
		Version:     1,
		Enforcement: contract.Enforcement{BlockOn: []string{"novel_capability"}},
	}
	got = determineConclusion(1, 0, 0, 0, 5, c)
	if got != ConclusionActionRequired {
		t.Errorf("LLM cap + block_on: want action_required, got %q", got)
	}
}
