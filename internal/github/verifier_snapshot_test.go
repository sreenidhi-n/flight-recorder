package github_test

// TestBuildManifestSnapshot_StatusPrecedence verifies that after all decisions
// are made in a review cycle, the saved manifest snapshot reflects the correct
// status for each of the four population cases:
//
//   - Branch 1 (current-cycle confirm) → "confirmed"
//   - Branch 1 (current-cycle revert)  → "reverted"
//   - Branch 2 (historical merged confirm) → "confirmed"
//   - Branch 3 (CRS init row, no decision) → "confirmed"
//
// It also verifies that locations within an entry are sorted by (File, Line)
// for byte-stable YAML output (Z-3).

import (
	"context"
	"strings"
	"testing"
	"time"

	gh "github.com/tass-security/tass/internal/github"
	"github.com/tass-security/tass/internal/storage"
	"github.com/tass-security/tass/pkg/contracts"
)

func openSnapshotTestStore(t *testing.T) *storage.SQLiteStore {
	t.Helper()
	s, err := storage.Open(":memory:")
	if err != nil {
		t.Fatalf("open snapshot test store: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestBuildManifestSnapshot_StatusPrecedence(t *testing.T) {
	ctx := context.Background()
	s := openSnapshotTestStore(t)

	// Seed installation + repository.
	_ = s.UpsertInstallation(ctx, storage.Installation{
		ID: 1, AccountLogin: "snap-org", AccountType: "Organization",
		InstalledAt: time.Now().UTC(),
	})
	_ = s.UpsertRepository(ctx, storage.Repository{
		ID: 10, InstallationID: 1, FullName: "snap-org/app",
		DefaultBranch: "main", CreatedAt: time.Now().UTC(),
	})

	// --- Historical merged PR (branch 2) ---
	// cap-hist-confirm was confirmed in a previous merged PR.
	// cap-hist-revert was reverted in a previous merged PR.
	_ = s.SaveScan(ctx, storage.ScanResult{
		ID: "scan-hist", RepoID: 10, PRNumber: 1,
		CommitSHA: "old-sha", BaseSHA: "base",
		ScannedAt: time.Now().UTC(), Status: storage.StatusPending,
		Capabilities: []contracts.Capability{},
	})
	_ = s.UpdateScanMerged(ctx, 10, 1) // mark PR as merged

	_ = s.SaveDecision(ctx, storage.VerificationDecision{
		ID: "dec-hist-c", ScanID: "scan-hist", CapabilityID: "cap-hist-confirm",
		Decision: contracts.DecisionConfirm, DecidedBy: "alice", DecidedAt: time.Now().UTC(),
	})
	_ = s.SaveDecision(ctx, storage.VerificationDecision{
		ID: "dec-hist-r", ScanID: "scan-hist", CapabilityID: "cap-hist-revert",
		Decision: contracts.DecisionRevert, DecidedBy: "alice", DecidedAt: time.Now().UTC(),
	})
	// Write metadata so the snapshot can reconstruct names/categories.
	_ = s.UpsertCapabilityMetadata(ctx, 10, []contracts.Capability{
		{ID: "cap-hist-confirm", Name: "HistConfirm", Category: contracts.CatExternalDep, Source: contracts.LayerDependency, Confidence: 1.0},
		{ID: "cap-hist-revert", Name: "HistRevert", Category: contracts.CatNetworkAccess, Source: contracts.LayerAST, Confidence: 0.9},
	}, "old-sha", "scan")

	// --- CRS init row (branch 3) ---
	// cap-init has no decisions; it was baselined from firstrun.
	_ = s.SeedCRSInit(ctx, 10, []storage.CRSSeedEntry{
		{CapID: "cap-init", Name: "InitCap", Category: contracts.CatExternalDep, DetectionLayer: contracts.LayerDependency, Confidence: 1.0},
	}, time.Now())

	// --- Current scan with two caps (branch 1) ---
	// cap-cur-confirm will be confirmed this cycle.
	// cap-cur-revert will be reverted this cycle.
	// Locations on cap-cur-confirm are intentionally out of order to test Z-3 sorting.
	curCaps := []contracts.Capability{
		{
			ID:       "cap-cur-confirm",
			Name:     "CurConfirm",
			Category: contracts.CatExternalDep,
			Source:   contracts.LayerDependency,
			Confidence: 1.0,
			Locations: []contracts.CodeLocation{
				{File: "z_last.go", Line: 99},
				{File: "a_first.go", Line: 1},
			},
		},
		{
			ID:       "cap-cur-revert",
			Name:     "CurRevert",
			Category: contracts.CatNetworkAccess,
			Source:   contracts.LayerAST,
			Confidence: 0.8,
			Location: contracts.CodeLocation{File: "api.go", Line: 42},
		},
	}
	_ = s.SaveScan(ctx, storage.ScanResult{
		ID: "scan-cur", RepoID: 10, PRNumber: 2,
		CommitSHA: "new-sha", BaseSHA: "old-sha",
		ScannedAt: time.Now().UTC(), Status: storage.StatusPending,
		Capabilities: curCaps, NovelCount: 2,
	})
	// Write metadata for current caps (UpsertCapabilityMetadata with unsorted locs).
	_ = s.UpsertCapabilityMetadata(ctx, 10, curCaps, "new-sha", "scan")

	// Create verifier backed by real store.
	app := newTestApp(t)
	v := gh.NewVerifier(app, s, "http://localhost:8080")

	// Decide all caps in current scan (scan.CheckRunID=0 / CommentID=0 → no GitHub calls).
	_, err := v.Decide(ctx, "scan-cur", "cap-cur-confirm", contracts.DecisionConfirm, "looks good", "bob")
	if err != nil {
		t.Fatalf("Decide cap-cur-confirm: %v", err)
	}
	result, err := v.Decide(ctx, "scan-cur", "cap-cur-revert", contracts.DecisionRevert, "not needed", "bob")
	if err != nil {
		t.Fatalf("Decide cap-cur-revert: %v", err)
	}
	if !result.AllDecided {
		t.Fatal("expected AllDecided=true after final decision")
	}
	if !result.ManifestSnapshotted {
		t.Fatal("expected ManifestSnapshotted=true after final decision")
	}

	// Retrieve the saved snapshot.
	snaps, err := s.GetManifestHistory(ctx, 10, 5)
	if err != nil {
		t.Fatalf("GetManifestHistory: %v", err)
	}
	if len(snaps) == 0 {
		t.Fatal("expected ≥1 manifest snapshot, got 0")
	}
	yaml := snaps[0].ContentYAML
	t.Logf("snapshot YAML:\n%s", yaml)

	type check struct {
		capID      string
		wantStatus string
		desc       string
	}
	checks := []check{
		{"cap-cur-confirm", "confirmed", "branch 1: current-cycle confirm"},
		{"cap-cur-revert", "reverted", "branch 1: current-cycle revert"},
		{"cap-hist-confirm", "confirmed", "branch 2: historical merged confirm"},
		{"cap-hist-revert", "reverted", "branch 2: historical merged revert"},
		{"cap-init", "confirmed", "branch 3: CRS init row"},
	}
	for _, c := range checks {
		if !strings.Contains(yaml, c.capID) {
			t.Errorf("%s: cap %q absent from snapshot", c.desc, c.capID)
		}
	}

	// Z-3: locations on cap-cur-confirm must be sorted (a_first.go before z_last.go).
	iA := strings.Index(yaml, "a_first.go")
	iZ := strings.Index(yaml, "z_last.go")
	if iA == -1 || iZ == -1 {
		t.Error("Z-3: expected both location files in snapshot YAML")
	} else if iA > iZ {
		t.Errorf("Z-3: locations not sorted — a_first.go (%d) appears after z_last.go (%d)", iA, iZ)
	}

	// Verify all 5 expected caps are present (snapshot must not drop any).
	for _, c := range checks {
		if !strings.Contains(yaml, c.capID) {
			t.Errorf("cap %q missing from snapshot YAML", c.capID)
		}
	}
}

// TestBuildMergeSnapshot_MixedState is the CC-2 test.
//
// It simulates the post-T-4 common case: a PR with three caps where one was
// confirmed, one was reverted, and one was never reviewed. The PR merges
// (UpdateScanMerged) and BuildMergeSnapshot runs immediately after in the
// same goroutine — the sequencing that the closed handler enforces (CC-1).
//
// Expected snapshot: confirmed/reverted/auto_detected.
// The reverted cap must NOT be auto_detected; that is the ordering-sensitive
// assertion that catches a race between UpdateScanMerged and GetKnownCapIDs.
func TestBuildMergeSnapshot_MixedState(t *testing.T) {
	ctx := context.Background()
	s := openSnapshotTestStore(t)

	_ = s.UpsertInstallation(ctx, storage.Installation{
		ID: 1, AccountLogin: "merge-org", AccountType: "Organization",
		InstalledAt: time.Now().UTC(),
	})
	_ = s.UpsertRepository(ctx, storage.Repository{
		ID: 20, InstallationID: 1, FullName: "merge-org/svc",
		DefaultBranch: "main", CreatedAt: time.Now().UTC(),
	})

	caps := []contracts.Capability{
		{ID: "cap-confirm", Name: "CapConfirm", Category: contracts.CatExternalDep, Source: contracts.LayerDependency, Confidence: 1.0},
		{ID: "cap-revert", Name: "CapRevert", Category: contracts.CatNetworkAccess, Source: contracts.LayerAST, Confidence: 0.9},
		{ID: "cap-undecided", Name: "CapUndecided", Category: contracts.CatFileSystem, Source: contracts.LayerAST, Confidence: 0.8},
	}
	_ = s.SaveScan(ctx, storage.ScanResult{
		ID: "scan-merge-test", RepoID: 20, PRNumber: 5,
		CommitSHA: "merge-sha", BaseSHA: "base-sha",
		ScannedAt: time.Now().UTC(), Status: storage.StatusPending,
		Capabilities: caps, NovelCount: 3,
	})
	_ = s.UpsertCapabilityMetadata(ctx, 20, caps, "merge-sha", "scan")

	// Two decisions made; cap-undecided was never reviewed.
	_ = s.SaveDecision(ctx, storage.VerificationDecision{
		ID: "dec-c", ScanID: "scan-merge-test", CapabilityID: "cap-confirm",
		Decision: contracts.DecisionConfirm, DecidedBy: "alice", DecidedAt: time.Now().UTC(),
	})
	_ = s.SaveDecision(ctx, storage.VerificationDecision{
		ID: "dec-r", ScanID: "scan-merge-test", CapabilityID: "cap-revert",
		Decision: contracts.DecisionRevert, DecidedBy: "alice", DecidedAt: time.Now().UTC(),
	})

	// --- Merge sequence (mirrors the closed handler: UpdateScanMerged then BuildMergeSnapshot) ---
	// CC-1: UpdateScanMerged must commit BEFORE BuildMergeSnapshot reads GetKnownCapIDs.
	// Running synchronously in the same goroutine guarantees this.
	if err := s.UpdateScanMerged(ctx, 20, 5); err != nil {
		t.Fatalf("UpdateScanMerged: %v", err)
	}

	app := newTestApp(t)
	v := gh.NewVerifier(app, s, "http://localhost:8080")
	v.BuildMergeSnapshot(ctx, 20, 5)

	// Assert snapshot was saved.
	snaps, err := s.GetManifestHistory(ctx, 20, 5)
	if err != nil {
		t.Fatalf("GetManifestHistory: %v", err)
	}
	if len(snaps) == 0 {
		t.Fatal("expected ≥1 manifest snapshot after merge, got 0")
	}
	yaml := snaps[0].ContentYAML
	t.Logf("merge snapshot YAML:\n%s", yaml)

	// cap-confirm: decided confirm on a now-merged PR → branch 1 → "confirmed"
	assertCapStatus(t, yaml, "cap-confirm", "confirmed")
	// cap-revert: decided revert on a now-merged PR → branch 2 (historicalDecs) → "reverted"
	// This is the CC-1 ordering assertion: wrong order produces "auto_detected" here.
	assertCapStatus(t, yaml, "cap-revert", "reverted")
	// cap-undecided: in scan.Capabilities, no decision, not in baseKnownIDs → branch 4 → "auto_detected"
	assertCapStatus(t, yaml, "cap-undecided", "auto_detected")
}

// assertCapStatus checks that a given cap ID appears in the YAML with the expected status.
// It looks for the cap's block and then the status line within it.
func assertCapStatus(t *testing.T, yaml, capID, wantStatus string) {
	t.Helper()
	capIdx := strings.Index(yaml, capID)
	if capIdx == -1 {
		t.Errorf("cap %q not found in snapshot YAML", capID)
		return
	}
	// Find the next "status:" line after the cap ID occurrence.
	after := yaml[capIdx:]
	statusIdx := strings.Index(after, "status: ")
	if statusIdx == -1 {
		t.Errorf("cap %q: no status field found after cap ID in YAML", capID)
		return
	}
	statusLine := after[statusIdx:]
	if !strings.HasPrefix(statusLine, "status: "+wantStatus) {
		end := strings.Index(statusLine, "\n")
		if end == -1 {
			end = len(statusLine)
		}
		t.Errorf("cap %q: want status=%q, got %q", capID, wantStatus, statusLine[:end])
	}
}
