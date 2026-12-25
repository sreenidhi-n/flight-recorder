package mitigation

import (
	"testing"

	"github.com/tass-security/tass/internal/storage"
	"github.com/tass-security/tass/pkg/contracts"
)

// TestCapFromMeta_LocationOrderIndependent verifies CCC-1: capFromMeta must pick
// the same primary location regardless of the array order of CapabilityMeta.Locations.
//
// Locations is last-writer-wins and arrives in AST-walk order, which can differ
// between re-scans of the same cap. Picking Locations[0] from an unsorted array is
// position-dependent — a re-scan in a different goroutine-scheduling order produces a
// different primary location → different Snippet (Location is embedded in IaC templates)
// → D-2 violation on a control artifact.
func TestCapFromMeta_LocationOrderIndependent(t *testing.T) {
	locs := []contracts.CodeLocation{
		{File: "z_service.go", Line: 10},
		{File: "a_client.go", Line: 5},
		{File: "m_handler.go", Line: 3},
	}
	// reversed simulates a re-scan that produces the same locations in a different
	// AST-walk order.
	reversed := []contracts.CodeLocation{locs[2], locs[1], locs[0]}

	base := storage.CapabilityMeta{
		CapID:     "ast:go:net/http:Client.Do",
		Name:      "HTTP client",
		Category:  contracts.CatNetworkAccess,
		Locations: locs,
	}
	rescan := base
	rescan.Locations = reversed

	cap1 := capFromMeta(base)
	cap2 := capFromMeta(rescan)

	if cap1.Location != cap2.Location {
		t.Errorf("CCC-1: capFromMeta location selection is not stable across Locations array order\n  order1 → %v\n  order2 → %v", cap1.Location, cap2.Location)
	}
	// After (File ASC, Line ASC) sort, Locations[0] must be the alphabetically first file.
	if cap1.Location.File != "a_client.go" {
		t.Errorf("expected primary location to be alphabetically first file (a_client.go), got %s", cap1.Location.File)
	}
}

// TestCapFromMeta_CrossScanSnippetIdentical verifies that the Snippet (which embeds
// Location via {{ .Location }} in IaC templates) is byte-identical when the same cap
// is scanned twice with Locations in different array order.
// The cross-surface test (AAA-2) checks CLI/API match each other but cannot catch this:
// all three surfaces call ForCap so they match even if ForCap is unstable across re-scans.
func TestCapFromMeta_CrossScanSnippetIdentical(t *testing.T) {
	locs := []contracts.CodeLocation{
		{File: "z_last.go", Line: 99},
		{File: "a_first.go", Line: 1},
	}
	reversed := []contracts.CodeLocation{locs[1], locs[0]}

	base := storage.CapabilityMeta{
		CapID:     "ast:go:net/http:Client.Do",
		Name:      "HTTP client",
		Category:  contracts.CatNetworkAccess,
		Locations: locs,
	}
	rescan := base
	rescan.Locations = reversed

	data1 := GenerateMitigationDataFromCap(capFromMeta(base))
	data2 := GenerateMitigationDataFromCap(capFromMeta(rescan))

	if data1.Snippet != data2.Snippet {
		t.Errorf("CCC-1: Snippet differs for same cap with Locations in different order\n  scan1: %q\n  scan2: %q", data1.Snippet, data2.Snippet)
	}
}

// TestCapFromMeta_SingleLocation_Unchanged verifies that a cap with one location
// is not affected by the sort (no copy overhead changes behaviour for the common case).
func TestCapFromMeta_SingleLocation_Unchanged(t *testing.T) {
	loc := contracts.CodeLocation{File: "src/client.go", Line: 42}
	m := storage.CapabilityMeta{
		CapID:     "ast:go:net/http:Client.Do",
		Name:      "HTTP client",
		Category:  contracts.CatNetworkAccess,
		Locations: []contracts.CodeLocation{loc},
	}
	cap := capFromMeta(m)
	if cap.Location != loc {
		t.Errorf("single-location cap: expected %v, got %v", loc, cap.Location)
	}
}

// TestCapFromMeta_NoLocations_ZeroLocation verifies the nil/empty case: no Location
// is set (zero value) so the Markdown omits the "Detected at" row cleanly.
func TestCapFromMeta_NoLocations_ZeroLocation(t *testing.T) {
	m := storage.CapabilityMeta{
		CapID:    "ast:go:net/http:Client.Do",
		Name:     "HTTP client",
		Category: contracts.CatNetworkAccess,
	}
	cap := capFromMeta(m)
	if cap.Location.File != "" || cap.Location.Line != 0 {
		t.Errorf("no-locations cap: expected zero Location, got %v", cap.Location)
	}
}
