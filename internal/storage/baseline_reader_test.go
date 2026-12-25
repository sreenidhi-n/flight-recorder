package storage_test

// During-window reader tests (UU-3): assert that each of the five non-CBOM
// readers returns a non-phantom-clean signal while a baseline is in progress.
// CBOM during-window tests live in internal/server/cbom_test.go.

import (
	"context"
	"testing"
	"time"

	"github.com/tass-security/tass/internal/storage"
	"github.com/tass-security/tass/pkg/contracts"
)

// seedWindowRepo creates a repo with an in-progress baseline scan and no
// finalized PR scans. Returns (repoID, baselineScanID).
func seedWindowRepo(t *testing.T, s *storage.SQLiteStore, instID int64, repoID int64) string {
	t.Helper()
	ctx := context.Background()
	_ = s.UpsertInstallation(ctx, storage.Installation{
		ID: instID, AccountLogin: "window-org", AccountType: "Organization",
		InstalledAt: time.Now().UTC(),
	})
	_ = s.UpsertRepository(ctx, storage.Repository{
		ID: repoID, InstallationID: instID, FullName: "window-org/app",
		DefaultBranch: "main", CreatedAt: time.Now().UTC(),
	})
	sid := "baseline-window-scan"
	if err := s.SaveBaselineScan(ctx, storage.ScanResult{
		ID: sid, RepoID: repoID, InstallationID: instID,
		HeadBranch: "main", CommitSHA: "sha-window",
		ScannedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("seedWindowRepo: SaveBaselineScan: %v", err)
	}
	// Claim to put the row in in_progress state.
	if ok, err := s.ClaimBaseline(ctx, sid); err != nil || !ok {
		t.Fatalf("seedWindowRepo: ClaimBaseline: ok=%v err=%v", ok, err)
	}
	return sid
}

// TestGetUnreviewed_BaselineInProgressBucket verifies that GetUnreviewed puts
// a repo with an in-progress baseline into the BaselineInProgress bucket, not
// PendingInitialScan and not the unreviewed capabilities bucket (UU-3).
func TestGetUnreviewed_BaselineInProgressBucket(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	seedWindowRepo(t, s, 20, 300)

	agg, err := s.GetUnreviewed(ctx, 20)
	if err != nil {
		t.Fatalf("GetUnreviewed: %v", err)
	}

	found := false
	for _, name := range agg.BaselineInProgress {
		if name == "window-org/app" {
			found = true
		}
	}
	if !found {
		t.Errorf("BaselineInProgress: want window-org/app, got %v", agg.BaselineInProgress)
	}
	// Must NOT appear in PendingInitialScan (that bucket is for repos with NO scan at all).
	for _, name := range agg.PendingInitialScan {
		if name == "window-org/app" {
			t.Error("window-org/app must not be in PendingInitialScan during baseline scan")
		}
	}
}

// TestGetStats_ExcludesBaselineScan verifies that GetStats counts only scan_kind='pr'
// rows, so a pending baseline scan doesn't inflate TotalScans or TotalCaps (UU-3).
func TestGetStats_ExcludesBaselineScan(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	seedWindowRepo(t, s, 21, 301)

	stats, err := s.GetStats(ctx, 301)
	if err != nil {
		t.Fatalf("GetStats: %v", err)
	}
	if stats.TotalScans != 0 {
		t.Errorf("TotalScans: want 0 (baseline excluded), got %d", stats.TotalScans)
	}
	if stats.TotalCaps != 0 {
		t.Errorf("TotalCaps: want 0 (baseline excluded), got %d", stats.TotalCaps)
	}
}

// TestCountPendingScans_ExcludesBaselineScan verifies that CountPendingScans counts
// only scan_kind='pr' rows — a baseline scan must not inflate the pending count (UU-3).
func TestCountPendingScans_ExcludesBaselineScan(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	seedWindowRepo(t, s, 22, 302)

	count := s.CountPendingScans(ctx, 22)
	if count != 0 {
		t.Errorf("CountPendingScans: want 0 (baseline excluded), got %d", count)
	}
}

// TestGetScansByRepo_BaselineScanVisible verifies that GetScansByRepo returns
// the baseline scan row (compliance filter is at the report layer, not storage).
// This is the positive case: the storage method itself is unfiltered; the
// compliance report_test.go covers the report-layer PR-only filter.
func TestGetScansByRepo_BaselineScanVisible(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	seedWindowRepo(t, s, 23, 303)

	scans, err := s.GetScansByRepo(ctx, 303, 10)
	if err != nil {
		t.Fatalf("GetScansByRepo: %v", err)
	}
	if len(scans) != 1 {
		t.Fatalf("GetScansByRepo: want 1 scan, got %d", len(scans))
	}
	if scans[0].ScanKind != "baseline" {
		t.Errorf("ScanKind: want baseline, got %q", scans[0].ScanKind)
	}
}

// TestGetKnownCapIDs_EmptyDuringBaseline verifies that GetKnownCapIDs returns an
// empty set while the baseline is in_progress (no finalized init rows). This is
// the "safe direction" guard: treating an empty known set as "no prior knowledge"
// is safe for the PR pipeline — it will treat all PR caps as novel, which errs
// on the side of surfacing more for review rather than silently ignoring them (UU-3).
func TestGetKnownCapIDs_EmptyDuringBaseline(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	seedWindowRepo(t, s, 24, 304)

	// Before FinalizeBaseline, no caps have been committed to capability_review_state
	// with source='init'. Known set must be empty.
	known, err := s.GetKnownCapIDs(ctx, 304)
	if err != nil {
		t.Fatalf("GetKnownCapIDs: %v", err)
	}
	if len(known) != 0 {
		t.Errorf("GetKnownCapIDs during baseline: want empty, got %d entries", len(known))
	}
}

// TestGetBaselineCoverageGaps_EmptyDuringBaseline verifies that the baseline coverage
// gaps query returns no rows while the baseline is in_progress (FinalizeBaseline
// hasn't been called yet), so the CBOM's coverage section reflects only PR-scan gaps
// and does not misread a partial state as "no gaps" (UU-3).
func TestGetBaselineCoverageGaps_EmptyDuringBaseline(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	seedWindowRepo(t, s, 25, 305)

	// Seed a PR scan with a gap to confirm PR-scan gaps still surface.
	_ = s.SaveScan(ctx, storage.ScanResult{
		ID: "pr-scan-305", RepoID: 305, PRNumber: 1,
		CommitSHA: "sha-pr", BaseSHA: "base",
		ScannedAt: time.Now().UTC(), Status: storage.StatusPending,
		Capabilities: []contracts.Capability{}, NovelCount: 0,
	})
	_ = s.UpdateScanMerged(ctx, 305, 1)
	_ = s.SaveCoverageGaps(ctx, "pr-scan-305", []contracts.CoverageGap{
		{Path: "api.go", Ref: "sha-pr", Reason: "fetch failed", Kind: contracts.GapNotScanned},
	})

	// Baseline coverage gaps: must be empty (FinalizeBaseline not called).
	baselineGaps, err := s.GetBaselineCoverageGaps(ctx, 305)
	if err != nil {
		t.Fatalf("GetBaselineCoverageGaps: %v", err)
	}
	if len(baselineGaps) != 0 {
		t.Errorf("GetBaselineCoverageGaps during in_progress baseline: want 0, got %d", len(baselineGaps))
	}

	// PR gaps must still surface (coverage union is PR + baseline gaps).
	prGaps, err := s.GetCoverageGapsByLatestMergedScan(ctx, 305)
	if err != nil {
		t.Fatalf("GetCoverageGapsByLatestMergedScan: %v", err)
	}
	if len(prGaps) != 1 {
		t.Errorf("GetCoverageGapsByLatestMergedScan: want 1 PR gap, got %d", len(prGaps))
	}
}
