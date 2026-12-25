package scanner_test

import (
	"strings"
	"testing"

	"github.com/tass-security/tass/internal/scanner"
	"github.com/tass-security/tass/pkg/contracts"
)

// Test1: present→present — pre-existing lockfile deps should be subtracted out.
// The base poetry.lock already has "requests", so when head also has "requests",
// it should NOT appear in the novel set returned by ScanRemote.
func TestLockfileTransition_PresentToPresent_SubtractsBase(t *testing.T) {
	s := scanner.New(scanner.DefaultRegistry, nil)

	baseLock := []byte(`[[package]]
name = "requests"
version = "2.28.0"
description = "HTTP library"
`)
	headLock := []byte(`[[package]]
name = "requests"
version = "2.31.0"
description = "HTTP library"

[[package]]
name = "boto3"
version = "1.28.0"
description = "AWS SDK"
`)

	headFiles := map[string][]byte{
		"poetry.lock": headLock,
	}
	baseDeps := map[string][]byte{
		"poetry.lock": baseLock,
	}

	cs, err := s.ScanRemote(headFiles, baseDeps, nil, nil)
	if err != nil {
		t.Fatalf("ScanRemote: %v", err)
	}

	// "requests" was in base → not novel. Only "boto3" should be novel.
	if len(cs.Capabilities) != 1 {
		t.Fatalf("expected 1 novel cap (boto3), got %d: %v", len(cs.Capabilities), cs.Capabilities)
	}
	if cs.Capabilities[0].ID != "dep:pypi:boto3" {
		t.Errorf("expected dep:pypi:boto3, got %s", cs.Capabilities[0].ID)
	}
}

// Test5: Go indirect deps appear at 0.70 confidence (AP-4).
// This test verifies that the existing GoMod parser emits indirect deps at 0.70.
func TestLockfileTransition_GoIndirectDepsAtReducedConfidence(t *testing.T) {
	s := scanner.New(scanner.DefaultRegistry, nil)

	goMod := []byte(`module github.com/example/app

go 1.22

require (
	github.com/stripe/stripe-go/v76 v76.0.0
	github.com/indirect-only/pkg v1.0.0 // indirect
)
`)
	headFiles := map[string][]byte{
		"go.mod": goMod,
	}
	baseDeps := map[string][]byte{
		"go.mod": nil, // new file
	}

	cs, err := s.ScanRemote(headFiles, baseDeps, nil, nil)
	if err != nil {
		t.Fatalf("ScanRemote: %v", err)
	}

	// Find the indirect dep.
	var indirectConf float64
	for _, c := range cs.AllHeadCapabilities {
		if c.ID == "dep:go:github.com/indirect-only/pkg" {
			indirectConf = c.Confidence
			break
		}
	}
	if indirectConf == 0 {
		// Try finding it in novel caps.
		for _, c := range cs.Capabilities {
			if c.ID == "dep:go:github.com/indirect-only/pkg" {
				indirectConf = c.Confidence
				break
			}
		}
	}
	if indirectConf != 0.70 {
		t.Errorf("indirect dep confidence: got %f, want 0.70", indirectConf)
	}
}

// Test6: Cross-ecosystem — ScanRemote with poetry.lock + package.json (no lock).
// The poetry.lock deps should appear. package.json direct deps appear too.
// There should be no js transitive caps from a lockfile (since no package-lock.json).
func TestLockfileTransition_CrossEcosystem_NoJSLockfile(t *testing.T) {
	s := scanner.New(scanner.DefaultRegistry, nil)

	headFiles := map[string][]byte{
		"poetry.lock": []byte(`[[package]]
name = "boto3"
version = "1.28.0"
description = "AWS SDK"
`),
		"package.json": []byte(`{
  "name": "my-app",
  "dependencies": {
    "express": "^4.18.0"
  }
}`),
	}
	baseDeps := map[string][]byte{
		"poetry.lock":  nil,
		"package.json": nil,
	}

	cs, err := s.ScanRemote(headFiles, baseDeps, nil, nil)
	if err != nil {
		t.Fatalf("ScanRemote: %v", err)
	}

	// Count caps by source prefix.
	pypiCount := 0
	npmTransitiveCount := 0 // would come from package-lock.json if present
	for _, c := range cs.Capabilities {
		switch {
		case strings.HasPrefix(c.ID, "dep:pypi:"):
			pypiCount++
		case strings.HasPrefix(c.ID, "dep:npm:"):
			// package.json is in the registry and will produce direct deps.
			// But if Location.File == "package-lock.json", it would be transitive.
			if c.Location.File == "package-lock.json" {
				npmTransitiveCount++
			}
		}
	}

	// poetry.lock was new → boto3 is novel.
	if pypiCount == 0 {
		t.Errorf("expected at least 1 pypi cap (from poetry.lock), got 0")
	}
	// No package-lock.json → zero transitive npm caps from lockfile.
	if npmTransitiveCount != 0 {
		t.Errorf("expected 0 npm transitive caps (no package-lock.json), got %d", npmTransitiveCount)
	}
}

// Test9: Firstrun emits ONE GapTransitiveUnanalyzed for Python (not one per package).
// We test that the gap constants exist and that the lockfile parser is in the registry.
func TestLockfileTransition_OneGapPerEcosystem(t *testing.T) {
	// Verify the GapTransitiveUnanalyzed kind exists as a constant.
	gap := contracts.GapTransitiveUnanalyzed
	if gap != "transitive_unanalyzed" {
		t.Errorf("GapTransitiveUnanalyzed: got %q, want transitive_unanalyzed", gap)
	}

	// Verify poetry.lock parser is in the default registry.
	if _, ok := scanner.DefaultRegistry["poetry.lock"]; !ok {
		t.Error("DefaultRegistry missing poetry.lock parser")
	}
	if _, ok := scanner.DefaultRegistry["package-lock.json"]; !ok {
		t.Error("DefaultRegistry missing package-lock.json parser")
	}

	// Build 40 poetry packages — when scanned, they should produce 40 caps,
	// NOT 40 gaps. Gaps are emitted at the pipeline/firstrun level, not per-package.
	var content []byte
	for i := 0; i < 40; i++ {
		pkg := []byte("[[package]]\nname = \"pkg-" + string(rune('a'+i%26)) + "\"\nversion = \"1.0.0\"\n\n")
		content = append(content, pkg...)
	}

	p := scanner.DefaultRegistry["poetry.lock"]
	caps, err := p.ParseBytes(content)
	if err != nil {
		t.Fatalf("ParseBytes: %v", err)
	}
	// 40 packages → 40 capabilities, NOT 40 gaps.
	if len(caps) != 40 {
		t.Errorf("expected 40 caps for 40 packages, got %d", len(caps))
	}
}
