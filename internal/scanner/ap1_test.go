package scanner_test

// AP-1 tests: verify that pre-existing capabilities in touched files are not
// surfaced as novel after the base-subtraction fix (T-2).
//
// These tests call ScanRemote with the new baseSources parameter and will fail
// to compile until the scanner signature is updated. That is the intended
// failure mode: compile error = AP-1 not yet fixed.

import (
	"testing"

	"github.com/tass-security/tass/internal/scanner"
	"github.com/tass-security/tass/pkg/contracts"
)

// goFileWithHTTP returns a minimal Go source file containing an http.Get call.
func goFileWithHTTP() []byte {
	return []byte(`package client
import "net/http"
func fetch() { http.Get("https://example.com") }
`)
}

// goFileEmpty returns a minimal Go source file with no detectable capabilities.
func goFileEmpty() []byte {
	return []byte(`package client
func noop() {}
`)
}

// TestScanRemote_AP1_PreExistingCapNotNovel is the core AP-1 regression test.
// A capability present in BOTH head and base must NOT be returned as novel.
// Currently FAILS (compile error): ScanRemote does not yet accept baseSources.
func TestScanRemote_AP1_PreExistingCapNotNovel(t *testing.T) {
	rules := buildHTTPRule(t)
	s := scanner.New(scanner.DefaultRegistry, scanner.NewASTScanner(rules))

	headFile := goFileWithHTTP()
	baseFile := goFileWithHTTP() // identical — cap pre-existed

	cs, err := s.ScanRemote(
		map[string][]byte{"pkg/client.go": headFile},
		nil, // baseDeps
		map[string][]byte{"pkg/client.go": baseFile}, // baseSources
		nil, // baseCapIDsOverride — no cache in tests
	)
	if err != nil {
		t.Fatalf("ScanRemote: %v", err)
	}
	for _, c := range cs.Capabilities {
		if c.Source == contracts.LayerAST {
			t.Errorf("pre-existing AST cap %q should not be novel (AP-1); got %d caps total",
				c.ID, len(cs.Capabilities))
		}
	}
}

// TestScanRemote_AP1_AddedCapIsNovel verifies that a cap present at HEAD but
// absent at base IS surfaced. Regression guard: the fix must not suppress new caps.
func TestScanRemote_AP1_AddedCapIsNovel(t *testing.T) {
	rules := buildHTTPRule(t)
	s := scanner.New(scanner.DefaultRegistry, scanner.NewASTScanner(rules))

	cs, err := s.ScanRemote(
		map[string][]byte{"pkg/client.go": goFileWithHTTP()},
		nil,
		map[string][]byte{"pkg/client.go": goFileEmpty()}, // no HTTP at base
		nil,
	)
	if err != nil {
		t.Fatalf("ScanRemote: %v", err)
	}
	found := false
	for _, c := range cs.Capabilities {
		if c.Source == contracts.LayerAST {
			found = true
		}
	}
	if !found {
		t.Errorf("cap added in PR should be novel; got 0 AST caps (regression in AP-1 fix)")
	}
}

// TestScanRemote_AP1_NewFile_AllCapsNovel verifies that when baseSources has no
// entry for a file (nil map or missing key), all head caps are novel.
func TestScanRemote_AP1_NewFile_AllCapsNovel(t *testing.T) {
	rules := buildHTTPRule(t)
	s := scanner.New(scanner.DefaultRegistry, scanner.NewASTScanner(rules))

	// baseSources nil = new file, no base to compare against
	cs, err := s.ScanRemote(
		map[string][]byte{"pkg/client.go": goFileWithHTTP()},
		nil,
		nil,
		nil,
	)
	if err != nil {
		t.Fatalf("ScanRemote: %v", err)
	}
	found := false
	for _, c := range cs.Capabilities {
		if c.Source == contracts.LayerAST {
			found = true
		}
	}
	if !found {
		t.Errorf("new file: all caps should be novel; got 0 AST caps")
	}
}

// TestScanRemote_AP1_NilBaseEntry_AllCapsNovel verifies that a nil map value
// for a path in baseSources (explicit new-file sentinel) yields all caps novel.
func TestScanRemote_AP1_NilBaseEntry_AllCapsNovel(t *testing.T) {
	rules := buildHTTPRule(t)
	s := scanner.New(scanner.DefaultRegistry, scanner.NewASTScanner(rules))

	cs, err := s.ScanRemote(
		map[string][]byte{"pkg/client.go": goFileWithHTTP()},
		nil,
		map[string][]byte{"pkg/client.go": nil}, // explicit nil = new file
		nil,
	)
	if err != nil {
		t.Fatalf("ScanRemote: %v", err)
	}
	found := false
	for _, c := range cs.Capabilities {
		if c.Source == contracts.LayerAST {
			found = true
		}
	}
	if !found {
		t.Errorf("nil base entry: all caps should be novel; got 0 AST caps")
	}
}

// TestScanRemote_AP1_PartialOverlap verifies that when head has two AST caps
// and base has one of them, only the new one surfaces as novel.
func TestScanRemote_AP1_PartialOverlap(t *testing.T) {
	rules := buildHTTPRule(t)
	s := scanner.New(scanner.DefaultRegistry, scanner.NewASTScanner(rules))

	headFile := []byte(`package client
import "net/http"
func fetch() { http.Get("https://example.com") }
func post()  { http.Post("https://example.com", "application/json", nil) }
`)
	// base only had Get, not Post
	baseFile := []byte(`package client
import "net/http"
func fetch() { http.Get("https://example.com") }
`)

	cs, err := s.ScanRemote(
		map[string][]byte{"pkg/client.go": headFile},
		nil,
		map[string][]byte{"pkg/client.go": baseFile},
		nil,
	)
	if err != nil {
		t.Fatalf("ScanRemote: %v", err)
	}

	var astCaps []contracts.Capability
	for _, c := range cs.Capabilities {
		if c.Source == contracts.LayerAST {
			astCaps = append(astCaps, c)
		}
	}
	if len(astCaps) != 1 {
		t.Errorf("expected exactly 1 novel AST cap (Post), got %d: %v",
			len(astCaps), ap1CapIDs(astCaps))
	}
	if len(astCaps) == 1 && astCaps[0].ID != "ast:go:net/http:client:Post" {
		t.Errorf("expected novel cap to be http.Post, got %q", astCaps[0].ID)
	}
}

// TestScanRemote_AP1_PartialCache is the common-case test for the mixed warm/cold
// scenario: on a second push to the same base SHA, most files are cache hits and
// one edited file is a cache miss. All four files have pre-existing caps at base;
// none introduces a new cap. Expected result: zero novel AST capabilities.
//
// This test exercises the exact merge boundary: warm files arrive via
// baseCapIDsOverride; the cold file arrives via baseSources content.
// A bug that ignores one side silently reintroduces AP-1 for that half.
func TestScanRemote_AP1_PartialCache(t *testing.T) {
	rules := buildHTTPRule(t)
	s := scanner.New(scanner.DefaultRegistry, scanner.NewASTScanner(rules))

	// All four files contain http.Get — same cap at head and base.
	fileContent := goFileWithHTTP()

	headFiles := map[string][]byte{
		"pkg/a.go": fileContent,
		"pkg/b.go": fileContent,
		"pkg/c.go": fileContent,
		"pkg/d.go": fileContent, // the "cold" (recently edited) file
	}

	// Three files are warm: pipeline pre-computed their base cap IDs from cache.
	// These IDs must suppress the pre-existing caps for a.go, b.go, c.go.
	baseCapIDsOverride := map[string][]string{
		"pkg/a.go": {"ast:go:net/http:client:Get"},
		"pkg/b.go": {"ast:go:net/http:client:Get"},
		"pkg/c.go": {"ast:go:net/http:client:Get"},
		// d.go is absent — cache miss, content will be scanned
	}

	// One file is cold: base content is provided for the scanner to scan.
	baseSources := map[string][]byte{
		"pkg/d.go": fileContent, // same content at base — cap is pre-existing
	}

	cs, err := s.ScanRemote(headFiles, nil, baseSources, baseCapIDsOverride)
	if err != nil {
		t.Fatalf("ScanRemote: %v", err)
	}

	var astCaps []contracts.Capability
	for _, c := range cs.Capabilities {
		if c.Source == contracts.LayerAST {
			astCaps = append(astCaps, c)
		}
	}
	if len(astCaps) != 0 {
		t.Errorf("partial cache: expected 0 novel AST caps (all pre-existing), got %d: %v",
			len(astCaps), ap1CapIDs(astCaps))
	}
}

// TestScanRemote_AP1_CacheOverrideTakesPrecedence verifies that when a path
// appears in baseCapIDsOverride, that set is used and baseSources is not scanned.
// This guards the "which wins" contract: override always wins.
func TestScanRemote_AP1_CacheOverrideTakesPrecedence(t *testing.T) {
	rules := buildHTTPRule(t)
	s := scanner.New(scanner.DefaultRegistry, scanner.NewASTScanner(rules))

	// Head has http.Get — would be novel without base subtraction.
	headFile := goFileWithHTTP()

	// Override says base had http.Get (pre-existing) — should suppress the cap.
	// baseSources also has content, but it's empty (no caps).
	// If override wins: 0 novel caps. If content wins: 1 novel cap.
	baseCapIDsOverride := map[string][]string{
		"pkg/client.go": {"ast:go:net/http:client:Get"},
	}
	// Content disagrees (empty file = no base caps).
	// Override must take precedence — pipeline guarantees disjointness, so
	// in production this content would not be in baseSources. But the test
	// verifies the internal priority rule directly.
	baseSources := map[string][]byte{
		"pkg/client.go": goFileEmpty(),
	}

	cs, err := s.ScanRemote(
		map[string][]byte{"pkg/client.go": headFile},
		nil,
		baseSources,
		baseCapIDsOverride,
	)
	if err != nil {
		t.Fatalf("ScanRemote: %v", err)
	}
	for _, c := range cs.Capabilities {
		if c.Source == contracts.LayerAST {
			t.Errorf("override must win: cap %q should be suppressed by cached base ID", c.ID)
		}
	}
}

func ap1CapIDs(caps []contracts.Capability) []string {
	ids := make([]string, len(caps))
	for i, c := range caps {
		ids[i] = c.ID
	}
	return ids
}
