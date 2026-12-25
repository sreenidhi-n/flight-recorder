package server_test

import (
	"context"
	"testing"
	"time"

	"github.com/tass-security/tass/internal/server"
	"github.com/tass-security/tass/internal/storage"
	"github.com/tass-security/tass/pkg/contracts"
)

func openCBOMTestStore(t *testing.T) *storage.SQLiteStore {
	t.Helper()
	s, err := storage.Open(":memory:")
	if err != nil {
		t.Fatalf("open cbom test store: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func seedCBOMRepo(t *testing.T, s *storage.SQLiteStore) (repoID int64) {
	t.Helper()
	ctx := context.Background()
	_ = s.UpsertInstallation(ctx, storage.Installation{
		ID: 1, AccountLogin: "cbom-org", AccountType: "Organization",
		InstalledAt: time.Now().UTC(),
	})
	_ = s.UpsertRepository(ctx, storage.Repository{
		ID: 99, InstallationID: 1, FullName: "cbom-org/app",
		DefaultBranch: "main", CreatedAt: time.Now().UTC(),
	})
	return 99
}

// TestBuildCBOM_AllFiveStates verifies that all five CBOM statuses are correctly
// produced from seeded SQLite state. Each cap exercises one branch of FF-1.
func TestBuildCBOM_AllFiveStates(t *testing.T) {
	ctx := context.Background()
	s := openCBOMTestStore(t)
	repoID := seedCBOMRepo(t, s)

	now := time.Now().UTC()
	past := now.Add(-2 * time.Minute)

	// --- Scan 1: three caps, all merged ---
	caps1 := []contracts.Capability{
		{ID: "cap-confirm", Name: "CapConfirm", Category: contracts.CatExternalDep, Source: contracts.LayerDependency, Confidence: 1.0},
		{ID: "cap-revert-gone", Name: "CapRevertGone", Category: contracts.CatNetworkAccess, Source: contracts.LayerAST, Confidence: 0.9},
		{ID: "cap-unreviewed-merged", Name: "CapUnrevMerged", Category: contracts.CatFileSystem, Source: contracts.LayerAST, Confidence: 0.8},
	}
	_ = s.SaveScan(ctx, storage.ScanResult{
		ID: "scan-1", RepoID: repoID, PRNumber: 1,
		CommitSHA: "sha1", BaseSHA: "base",
		ScannedAt: past, Status: storage.StatusPending,
		Capabilities: caps1, NovelCount: 3,
	})
	_ = s.SaveScanCapabilityIDs(ctx, "scan-1", caps1)
	_ = s.UpsertCapabilityMetadata(ctx, repoID, caps1, "sha1", "scan")
	_ = s.UpdateScanMerged(ctx, repoID, 1)

	// Decisions for confirm and revert.
	_ = s.SaveDecision(ctx, storage.VerificationDecision{
		ID: "d1", ScanID: "scan-1", CapabilityID: "cap-confirm",
		Decision: contracts.DecisionConfirm, DecidedBy: "alice", DecidedAt: past,
	})
	_ = s.SaveDecision(ctx, storage.VerificationDecision{
		ID: "d2", ScanID: "scan-1", CapabilityID: "cap-revert-gone",
		Decision: contracts.DecisionRevert, DecidedBy: "alice", DecidedAt: past,
	})
	// Populate CRS for cap-confirm and cap-unreviewed-merged only.
	// cap-revert-gone intentionally has NO CRS row: absence of CRS → hasCRS=false
	// → reverted_not_observed (the code's else branch). This tests that the status
	// is reached without needing last_seen_at to predate the decision.
	_ = s.PopulateCRS(ctx, repoID, "sha1",
		[]contracts.Capability{caps1[0], caps1[2]}, "scan")

	// --- Scan 2: reverted_present cap (last_seen AFTER decision) ---
	capRP := contracts.Capability{
		ID: "cap-reverted-present", Name: "CapRevertPresent",
		Category: contracts.CatNetworkAccess, Source: contracts.LayerAST, Confidence: 0.7,
	}
	_ = s.SaveScan(ctx, storage.ScanResult{
		ID: "scan-2", RepoID: repoID, PRNumber: 2,
		CommitSHA: "sha2", BaseSHA: "sha1",
		ScannedAt: past, Status: storage.StatusPending,
		Capabilities: []contracts.Capability{capRP}, NovelCount: 1,
	})
	_ = s.SaveScanCapabilityIDs(ctx, "scan-2", []contracts.Capability{capRP})
	_ = s.UpsertCapabilityMetadata(ctx, repoID, []contracts.Capability{capRP}, "sha2", "scan")
	_ = s.UpdateScanMerged(ctx, repoID, 2)
	_ = s.SaveDecision(ctx, storage.VerificationDecision{
		ID: "d3", ScanID: "scan-2", CapabilityID: capRP.ID,
		Decision: contracts.DecisionRevert, DecidedBy: "bob", DecidedAt: past,
	})
	// Simulate re-observation AFTER the revert decision by calling PopulateCRS again
	// (last_seen_at = time.Now(), which is after past).
	_ = s.PopulateCRS(ctx, repoID, "sha2", []contracts.Capability{capRP}, "scan")

	// --- baselined_unreviewed: CRS init row, no decision ---
	_ = s.SeedCRSInit(ctx, repoID, []storage.CRSSeedEntry{
		{CapID: "cap-baselined", Name: "CapBaselined",
			Category: contracts.CatExternalDep, DetectionLayer: contracts.LayerDependency, Confidence: 1.0},
	}, past)

	// --- Build CBOM ---
	cbom, err := server.BuildCBOM(ctx, s, repoID, "cbom-org/app")
	if err != nil {
		t.Fatalf("BuildCBOM: %v", err)
	}

	// Index entries by ID for assertions.
	byID := make(map[string]server.CBOMEntry)
	for _, e := range cbom.Capabilities {
		byID[e.ID] = e
	}

	t.Logf("CBOM summary: %+v", cbom.Summary)
	for _, e := range cbom.Capabilities {
		t.Logf("  cap %-30s status=%s authorized_by=%v", e.ID, e.Status, e.AuthorizedBy)
	}

	// confirmed
	assertCBOMEntry(t, byID, "cap-confirm", "confirmed", "alice")

	// reverted_not_observed (no re-observation after decision)
	e := assertCBOMEntry(t, byID, "cap-revert-gone", "reverted_not_observed", "alice")
	if e.Note == "" {
		t.Error("reverted_not_observed: Note must carry the OQ-13 caveat (FF-3)")
	}

	// reverted_present (re-observed after decision)
	assertCBOMEntry(t, byID, "cap-reverted-present", "reverted_present", "bob")

	// baselined_unreviewed
	assertCBOMNullAuth(t, byID, "cap-baselined", "baselined_unreviewed")

	// unreviewed_merged
	assertCBOMNullAuth(t, byID, "cap-unreviewed-merged", "unreviewed_merged")

	// Summary counts
	if cbom.Summary.Confirmed != 1 {
		t.Errorf("summary.confirmed: want 1, got %d", cbom.Summary.Confirmed)
	}
	if cbom.Summary.RevertedNotObserved != 1 {
		t.Errorf("summary.reverted_not_observed: want 1, got %d", cbom.Summary.RevertedNotObserved)
	}
	if cbom.Summary.RevertedPresent != 1 {
		t.Errorf("summary.reverted_present: want 1, got %d", cbom.Summary.RevertedPresent)
	}
	if cbom.Summary.BasedlinedUnreviewed != 1 {
		t.Errorf("summary.baselined_unreviewed: want 1, got %d", cbom.Summary.BasedlinedUnreviewed)
	}
	if cbom.Summary.UnreviewedMerged != 1 {
		t.Errorf("summary.unreviewed_merged: want 1, got %d", cbom.Summary.UnreviewedMerged)
	}
	if cbom.Summary.Total != 5 {
		t.Errorf("summary.total: want 5, got %d", cbom.Summary.Total)
	}
}

// TestBuildCBOM_CoverageGaps verifies OQ-7: empty array when clean, kind-split counting (D-25).
func TestBuildCBOM_CoverageGaps(t *testing.T) {
	ctx := context.Background()
	s := openCBOMTestStore(t)
	repoID := seedCBOMRepo(t, s)

	_ = s.SaveScan(ctx, storage.ScanResult{
		ID: "scan-gaps", RepoID: repoID, PRNumber: 1,
		CommitSHA: "sha-g", BaseSHA: "base",
		ScannedAt: time.Now().UTC(), Status: storage.StatusPending,
		Capabilities: []contracts.Capability{}, NovelCount: 0,
	})
	_ = s.UpdateScanMerged(ctx, repoID, 1)

	// Save two gaps: one not_scanned (counts), one not_compared (does not count).
	_ = s.SaveCoverageGaps(ctx, "scan-gaps", []contracts.CoverageGap{
		{Path: "service/api.go", Ref: "sha-g", Reason: "fetch failed", Kind: contracts.GapNotScanned},
		{Path: "util/helper.go", Ref: "base", Reason: "extension change", Kind: contracts.GapNotCompared},
	})

	cbom, err := server.BuildCBOM(ctx, s, repoID, "cbom-org/app")
	if err != nil {
		t.Fatalf("BuildCBOM: %v", err)
	}

	sc := cbom.ScanCoverage
	if sc.Scope != "most_recent_merged_scan" {
		t.Errorf("ScanCoverage.Scope: want %q, got %q", "most_recent_merged_scan", sc.Scope)
	}
	if sc.Gaps == nil {
		t.Error("ScanCoverage.Gaps must be non-nil (empty array, not nil — D-20)")
	}
	if len(sc.Gaps) != 2 {
		t.Errorf("ScanCoverage.Gaps: want 2, got %d", len(sc.Gaps))
	}
	if sc.NotScannedCount != 1 {
		t.Errorf("NotScannedCount: want 1 (only GapNotScanned), got %d (D-25)", sc.NotScannedCount)
	}
}

// TestBuildCBOM_EmptyGapsNotNil verifies that an empty coverage_gaps section is
// [] not null — empty asserts "scan was complete" (D-20).
func TestBuildCBOM_EmptyGapsNotNil(t *testing.T) {
	ctx := context.Background()
	s := openCBOMTestStore(t)
	repoID := seedCBOMRepo(t, s)

	_ = s.SaveScan(ctx, storage.ScanResult{
		ID: "scan-clean", RepoID: repoID, PRNumber: 1,
		CommitSHA: "sha-c", BaseSHA: "base",
		ScannedAt: time.Now().UTC(), Status: storage.StatusPending,
	})
	_ = s.UpdateScanMerged(ctx, repoID, 1)
	// No SaveCoverageGaps call — scan was clean.

	cbom, err := server.BuildCBOM(ctx, s, repoID, "cbom-org/app")
	if err != nil {
		t.Fatalf("BuildCBOM: %v", err)
	}
	if cbom.ScanCoverage.Gaps == nil {
		t.Error("ScanCoverage.Gaps must be non-nil even when empty")
	}
	if len(cbom.ScanCoverage.Gaps) != 0 {
		t.Errorf("ScanCoverage.Gaps: want 0 gaps, got %d", len(cbom.ScanCoverage.Gaps))
	}
}

// TestBuildCBOM_ObservedAt verifies that observed_at is first_seen_at from CRS (P-4).
func TestBuildCBOM_ObservedAt(t *testing.T) {
	ctx := context.Background()
	s := openCBOMTestStore(t)
	repoID := seedCBOMRepo(t, s)

	firstSeen := time.Now().UTC().Add(-10 * time.Minute).Truncate(time.Second)
	cap := contracts.Capability{
		ID: "cap-ts", Name: "CapTS", Category: contracts.CatExternalDep, Source: contracts.LayerDependency, Confidence: 1.0,
	}
	_ = s.SaveScan(ctx, storage.ScanResult{
		ID: "scan-ts", RepoID: repoID, PRNumber: 1,
		CommitSHA: "sha-ts", BaseSHA: "base",
		ScannedAt: firstSeen, Status: storage.StatusPending,
		Capabilities: []contracts.Capability{cap}, NovelCount: 1,
	})
	_ = s.UpsertCapabilityMetadata(ctx, repoID, []contracts.Capability{cap}, "sha-ts", "scan")
	_ = s.UpdateScanMerged(ctx, repoID, 1)
	_ = s.SaveDecision(ctx, storage.VerificationDecision{
		ID: "d-ts", ScanID: "scan-ts", CapabilityID: cap.ID,
		Decision: contracts.DecisionConfirm, DecidedBy: "alice", DecidedAt: firstSeen,
	})
	// Populate CRS with a specific first_seen_at via the seed path.
	_ = s.SeedCRSInit(ctx, repoID, []storage.CRSSeedEntry{
		{CapID: cap.ID, Name: cap.Name, Category: cap.Category,
			DetectionLayer: cap.Source, Confidence: cap.Confidence},
	}, firstSeen)

	cbom, err := server.BuildCBOM(ctx, s, repoID, "cbom-org/app")
	if err != nil {
		t.Fatalf("BuildCBOM: %v", err)
	}

	byID := make(map[string]server.CBOMEntry)
	for _, e := range cbom.Capabilities {
		byID[e.ID] = e
	}
	e, ok := byID[cap.ID]
	if !ok {
		t.Fatalf("cap %q not found in CBOM", cap.ID)
	}
	if e.ObservedAt == nil {
		t.Fatal("observed_at must be set from CRS first_seen_at (P-4)")
	}
	// ObservedAt should be close to firstSeen (CRS insert truncates to second).
	diff := e.ObservedAt.Sub(firstSeen)
	if diff < 0 {
		diff = -diff
	}
	if diff > 2*time.Second {
		t.Errorf("observed_at: want ~%v, got %v (diff %v)", firstSeen, e.ObservedAt, diff)
	}
}

// TestBuildCBOM_TASSSince verifies tass_since is the earliest scan timestamp.
func TestBuildCBOM_TASSSince(t *testing.T) {
	ctx := context.Background()
	s := openCBOMTestStore(t)
	repoID := seedCBOMRepo(t, s)

	first := time.Now().UTC().Add(-1 * time.Hour).Truncate(time.Second)
	_ = s.SaveScan(ctx, storage.ScanResult{
		ID: "scan-early", RepoID: repoID, PRNumber: 1,
		CommitSHA: "sha-e", BaseSHA: "base",
		ScannedAt: first, Status: storage.StatusPending,
	})
	_ = s.UpdateScanMerged(ctx, repoID, 1)
	_ = s.SaveScan(ctx, storage.ScanResult{
		ID: "scan-late", RepoID: repoID, PRNumber: 2,
		CommitSHA: "sha-l", BaseSHA: "sha-e",
		ScannedAt: time.Now().UTC(), Status: storage.StatusPending,
	})

	cbom, err := server.BuildCBOM(ctx, s, repoID, "cbom-org/app")
	if err != nil {
		t.Fatalf("BuildCBOM: %v", err)
	}
	if cbom.TASSSince == nil {
		t.Fatal("tass_since must be set when scans exist")
	}
	diff := cbom.TASSSince.Sub(first)
	if diff < 0 {
		diff = -diff
	}
	if diff > 2*time.Second {
		t.Errorf("tass_since: want ~%v, got %v", first, cbom.TASSSince)
	}
}

// TestBuildCBOM_SpecFields verifies top-level CBOM fields.
func TestBuildCBOM_SpecFields(t *testing.T) {
	ctx := context.Background()
	s := openCBOMTestStore(t)
	repoID := seedCBOMRepo(t, s)

	cbom, err := server.BuildCBOM(ctx, s, repoID, "cbom-org/app")
	if err != nil {
		t.Fatalf("BuildCBOM: %v", err)
	}
	if cbom.SpecVersion != "0.1" {
		t.Errorf("spec_version: want 0.1, got %q", cbom.SpecVersion)
	}
	if cbom.Repo != "cbom-org/app" {
		t.Errorf("repo: want cbom-org/app, got %q", cbom.Repo)
	}
	if cbom.GeneratedAt.IsZero() {
		t.Error("generated_at must be set")
	}
	if cbom.ScanCoverage.Scope != "most_recent_merged_scan" {
		t.Errorf("scan_coverage.scope: want most_recent_merged_scan, got %q", cbom.ScanCoverage.Scope)
	}
	if cbom.Capabilities == nil {
		t.Error("capabilities must be non-nil (empty slice)")
	}
}

// TestBuildCBOM_BasedlinedThenUnreviewedMerged verifies GG-1b: a cap seeded by
// tass init (baselined_unreviewed) that later appears in a merged PR diff set
// undecided must appear EXACTLY ONCE in the CBOM as baselined_unreviewed.
// baselined_unreviewed takes precedence over unreviewed_merged because:
//   - GetKnownCapIDs returns the init CRS row → knownIDs contains the cap
//   - GetUnreviewedMergedCapIDs excludes source='init' rows
//   - BuildCBOM checks inKnown before the else clause
func TestBuildCBOM_BasedlinedThenUnreviewedMerged(t *testing.T) {
	ctx := context.Background()
	s := openCBOMTestStore(t)
	repoID := seedCBOMRepo(t, s)

	// Seed cap as init-baselined (source='init' CRS row).
	_ = s.SeedCRSInit(ctx, repoID, []storage.CRSSeedEntry{
		{CapID: "cap-both", Name: "CapBoth", Category: contracts.CatExternalDep,
			DetectionLayer: contracts.LayerDependency, Confidence: 1.0},
	}, time.Now().UTC().Add(-1*time.Hour))

	// Now simulate it also appearing in a merged PR diff set, undecided.
	cap := contracts.Capability{
		ID: "cap-both", Name: "CapBoth", Category: contracts.CatExternalDep,
		Source: contracts.LayerDependency, Confidence: 1.0,
	}
	_ = s.SaveScan(ctx, storage.ScanResult{
		ID: "scan-dual", RepoID: repoID, PRNumber: 10,
		CommitSHA: "sha-dual", BaseSHA: "base",
		ScannedAt: time.Now().UTC(), Status: storage.StatusPending,
		Capabilities: []contracts.Capability{cap}, NovelCount: 1,
	})
	_ = s.SaveScanCapabilityIDs(ctx, "scan-dual", []contracts.Capability{cap})
	_ = s.UpsertCapabilityMetadata(ctx, repoID, []contracts.Capability{cap}, "sha-dual", "scan")
	_ = s.UpdateScanMerged(ctx, repoID, 10)
	// No decision saved — cap is undecided on the merged PR.

	cbom, err := server.BuildCBOM(ctx, s, repoID, "cbom-org/app")
	if err != nil {
		t.Fatalf("BuildCBOM: %v", err)
	}

	// Count appearances — must be exactly one.
	var count int
	for _, e := range cbom.Capabilities {
		if e.ID == "cap-both" {
			count++
		}
	}
	if count != 1 {
		t.Errorf("GG-1b: cap-both appears %d times in CBOM, want exactly 1", count)
	}

	// The one entry must be baselined_unreviewed, not unreviewed_merged.
	byID := make(map[string]server.CBOMEntry)
	for _, e := range cbom.Capabilities {
		byID[e.ID] = e
	}
	assertCBOMNullAuth(t, byID, "cap-both", "baselined_unreviewed")

	// Summary must count it in baselined_unreviewed, not unreviewed_merged.
	if cbom.Summary.BasedlinedUnreviewed != 1 {
		t.Errorf("summary.baselined_unreviewed: want 1, got %d", cbom.Summary.BasedlinedUnreviewed)
	}
	if cbom.Summary.UnreviewedMerged != 0 {
		t.Errorf("summary.unreviewed_merged: want 0, got %d (GG-1b: init baseline takes precedence)", cbom.Summary.UnreviewedMerged)
	}
}

// TestBuildCBOM_BackfillGuardDegradesSafe verifies GG-3: a cap reverted whose
// CRS row has last_seen_source='backfill' must read reverted_not_observed, NOT
// reverted_present, even if last_seen_at > decided_at. The backfill timestamp
// is a lower bound (D-35); the guard prevents a false assertion of live presence.
// Degradation is safe: auditor reads "uncertain/not confirmed removed" not "gone".
func TestBuildCBOM_BackfillGuardDegradesSafe(t *testing.T) {
	ctx := context.Background()
	s := openCBOMTestStore(t)
	repoID := seedCBOMRepo(t, s)

	past := time.Now().UTC().Add(-2 * time.Minute)
	cap := contracts.Capability{
		ID: "cap-backfill-revert", Name: "CapBackfill",
		Category: contracts.CatNetworkAccess, Source: contracts.LayerAST, Confidence: 0.9,
	}
	_ = s.SaveScan(ctx, storage.ScanResult{
		ID: "scan-bf", RepoID: repoID, PRNumber: 1,
		CommitSHA: "sha-bf", BaseSHA: "base",
		ScannedAt: past, Status: storage.StatusPending,
		Capabilities: []contracts.Capability{cap}, NovelCount: 1,
	})
	_ = s.UpsertCapabilityMetadata(ctx, repoID, []contracts.Capability{cap}, "sha-bf", "scan")
	_ = s.UpdateScanMerged(ctx, repoID, 1)
	_ = s.SaveDecision(ctx, storage.VerificationDecision{
		ID: "d-bf", ScanID: "scan-bf", CapabilityID: cap.ID,
		Decision: contracts.DecisionRevert, DecidedBy: "alice", DecidedAt: past,
	})

	// Directly insert a backfill CRS row with last_seen_at AFTER decided_at.
	// This simulates the T-15 backfill migration (D-35): last_seen_at is a lower
	// bound, not a reliable observation timestamp.
	laterThan := past.Add(1 * time.Minute)
	_, err := s.DB().ExecContext(ctx, `
		INSERT INTO capability_review_state
			(repo_id, cap_id, first_seen_at, last_seen_at, last_seen_sha, source, last_seen_source)
		VALUES (?, ?, ?, ?, ?, 'backfill', 'backfill')
		ON CONFLICT(repo_id, cap_id) DO UPDATE SET
			last_seen_at = excluded.last_seen_at,
			last_seen_sha = excluded.last_seen_sha,
			last_seen_source = excluded.last_seen_source
	`, repoID, cap.ID, past.Format(time.RFC3339), laterThan.Format(time.RFC3339), "sha-bf")
	if err != nil {
		t.Fatalf("insert backfill CRS: %v", err)
	}

	cbom, err := server.BuildCBOM(ctx, s, repoID, "cbom-org/app")
	if err != nil {
		t.Fatalf("BuildCBOM: %v", err)
	}

	byID := make(map[string]server.CBOMEntry)
	for _, e := range cbom.Capabilities {
		byID[e.ID] = e
	}
	// Guard must suppress reverted_present; result must be reverted_not_observed.
	e := assertCBOMEntry(t, byID, cap.ID, "reverted_not_observed", "alice")
	// Must carry the BACKFILL-SPECIFIC note, not the generic OQ-13 caveat.
	// An auditor must be able to distinguish "scanned recently, not seen" from
	// "pre-observation baseline, current presence unknown" (HH-1).
	const wantBackfillNote = "revert recorded; current presence unknown " +
		"(pre-observation baseline — no diff-scoped scan has covered this file since)"
	if e.Note != wantBackfillNote {
		t.Errorf("GG-3/HH-1: backfill note wrong\n  want: %q\n  got:  %q", wantBackfillNote, e.Note)
	}
	// Must NOT assert reverted_present — that would claim the cap is live, which
	// the backfill timestamp cannot confirm.
	if e.Status == "reverted_present" {
		t.Error("GG-3: backfill guard failed — falsely asserted reverted_present from unreliable timestamp")
	}
}

// --- OQ-19 tests ---

// TestBaselineScan_BothExist_UnionShown verifies that when both a baseline scan and a
// merged PR scan exist, BuildCBOM shows the union: PR scan gaps (latest, specific to
// the PR) plus baseline gaps (permanent firstrun-cap blindspot). Both answer different
// questions and must both appear (T-14a / D-20 / D-52).
func TestBaselineScan_BothExist_UnionShown(t *testing.T) {
	ctx := context.Background()
	s := openCBOMTestStore(t)
	repoID := seedCBOMRepo(t, s)

	baselineTime := time.Now().UTC().Add(-2 * time.Hour).Truncate(time.Second)
	_ = s.SaveBaselineScan(ctx, storage.ScanResult{
		ID: "scan-init-99", RepoID: repoID, InstallationID: 1,
		HeadBranch: "main", CommitSHA: "sha-baseline",
		ScannedAt: baselineTime,
	})
	_ = s.SaveCoverageGaps(ctx, "scan-init-99", []contracts.CoverageGap{
		{Path: "large/file.go", Ref: "sha-baseline", Reason: "60-file cap", Kind: contracts.GapNotScanned},
	})

	_ = s.SaveScan(ctx, storage.ScanResult{
		ID: "scan-pr-1", RepoID: repoID, PRNumber: 1,
		CommitSHA: "sha-pr", BaseSHA: "sha-baseline",
		ScannedAt: time.Now().UTC(), Status: storage.StatusPending,
	})
	_ = s.UpdateScanMerged(ctx, repoID, 1)
	_ = s.SaveCoverageGaps(ctx, "scan-pr-1", []contracts.CoverageGap{
		{Path: "service/pr_file.go", Ref: "sha-pr", Reason: "ext skip", Kind: contracts.GapNotCompared},
	})

	cbom, err := server.BuildCBOM(ctx, s, repoID, "cbom-org/app")
	if err != nil {
		t.Fatalf("BuildCBOM: %v", err)
	}
	gaps := cbom.ScanCoverage.Gaps
	if gaps == nil {
		t.Fatal("ScanCoverage.Gaps must be non-nil")
	}
	// Both gaps must appear: PR scan gap + baseline gap (union, not one-or-the-other).
	if len(gaps) != 2 {
		t.Fatalf("BothExist: want 2 gaps (PR + baseline union), got %d", len(gaps))
	}
	paths := map[string]bool{}
	for _, g := range gaps {
		paths[g.Path] = true
	}
	if !paths["service/pr_file.go"] {
		t.Error("BothExist: PR scan gap service/pr_file.go missing from union")
	}
	if !paths["large/file.go"] {
		t.Error("BothExist: baseline gap large/file.go missing from union")
	}
	// PR gap is GapNotCompared; baseline gap is GapNotScanned.
	// NotScannedCount must count only the baseline gap (D-25).
	if cbom.ScanCoverage.NotScannedCount != 1 {
		t.Errorf("NotScannedCount: want 1 (baseline GapNotScanned only), got %d", cbom.ScanCoverage.NotScannedCount)
	}
}

// TestBaselineScan_SamePathBothGaps_BaselineWins verifies dedup priority when the same
// file path appears in both a baseline gap and a PR gap. The baseline gap (permanent:
// "never in capability graph") must win over the PR gap (transient: "wasn't in this PR").
// Uses different gap kinds on the same path so the surviving copy is unambiguous.
// Also verifies NotScannedCount is 1, not 0 (which would happen if the weaker PR gap won).
func TestBaselineScan_SamePathBothGaps_BaselineWins(t *testing.T) {
	ctx := context.Background()
	s := openCBOMTestStore(t)
	repoID := seedCBOMRepo(t, s)

	_ = s.SaveBaselineScan(ctx, storage.ScanResult{
		ID: "scan-init-99", RepoID: repoID, InstallationID: 1,
		HeadBranch: "main", CommitSHA: "sha-base",
		ScannedAt: time.Now().UTC().Add(-2 * time.Hour),
	})
	// Baseline gap for src/auth.go: GapNotScanned (permanent — never in graph).
	_ = s.SaveCoverageGaps(ctx, "scan-init-99", []contracts.CoverageGap{
		{Path: "src/auth.go", Ref: "sha-base", Reason: "firstrun cap", Kind: contracts.GapNotScanned},
	})

	_ = s.SaveScan(ctx, storage.ScanResult{
		ID: "scan-pr-1", RepoID: repoID, PRNumber: 1,
		CommitSHA: "sha-pr", BaseSHA: "sha-base",
		ScannedAt: time.Now().UTC(), Status: storage.StatusPending,
	})
	_ = s.UpdateScanMerged(ctx, repoID, 1)
	// PR gap for the SAME path: GapNotCompared (transient — couldn't compare in this PR).
	_ = s.SaveCoverageGaps(ctx, "scan-pr-1", []contracts.CoverageGap{
		{Path: "src/auth.go", Ref: "sha-pr", Reason: "stale sha", Kind: contracts.GapNotCompared},
	})

	cbom, err := server.BuildCBOM(ctx, s, repoID, "cbom-org/app")
	if err != nil {
		t.Fatalf("BuildCBOM: %v", err)
	}
	gaps := cbom.ScanCoverage.Gaps
	// Only one entry for src/auth.go — no double-counting.
	if len(gaps) != 1 {
		t.Fatalf("SamePath: want 1 gap (deduped), got %d", len(gaps))
	}
	// Baseline gap must win: kind must be GapNotScanned (not GapNotCompared).
	if gaps[0].Kind != contracts.GapNotScanned {
		t.Errorf("SamePath: baseline must win; want GapNotScanned, got %s (PR gap leaked through)", gaps[0].Kind)
	}
	if gaps[0].Reason != "firstrun cap" {
		t.Errorf("SamePath: baseline must win; want reason 'firstrun cap', got %q", gaps[0].Reason)
	}
	// NotScannedCount must be 1 (GapNotScanned survived), not 0 (which would mean GapNotCompared won).
	if cbom.ScanCoverage.NotScannedCount != 1 {
		t.Errorf("NotScannedCount: want 1 (GapNotScanned from baseline), got %d", cbom.ScanCoverage.NotScannedCount)
	}
}

// TestBaselineScan_FirstrunOnly_ShowsBaselineGaps verifies that when only a baseline
// scan exists (no PR scans yet), the CBOM surfaces the baseline's coverage gaps so
// the repo does not falsely assert complete coverage (T-14a / D-20).
// D-52/path-8 routing invariant is preserved: TestBaselineScan_RoutingInvariant
// covers the case where a PR scan exists and takes precedence.
func TestBaselineScan_FirstrunOnly_ShowsBaselineGaps(t *testing.T) {
	ctx := context.Background()
	s := openCBOMTestStore(t)
	repoID := seedCBOMRepo(t, s)

	_ = s.SaveBaselineScan(ctx, storage.ScanResult{
		ID: "scan-init-99", RepoID: repoID, InstallationID: 1,
		HeadBranch: "main", CommitSHA: "sha-base",
		ScannedAt: time.Now().UTC(),
	})
	// Simulate the 60-file cap: firstrun saves a gap for the baseline.
	_ = s.SaveCoverageGaps(ctx, "scan-init-99", []contracts.CoverageGap{
		{Path: "src/bigfile.go", Ref: "sha-base", Reason: "60-file cap", Kind: contracts.GapNotScanned},
	})

	cbom, err := server.BuildCBOM(ctx, s, repoID, "cbom-org/app")
	if err != nil {
		t.Fatalf("BuildCBOM: %v", err)
	}
	gaps := cbom.ScanCoverage.Gaps
	if gaps == nil {
		t.Fatal("ScanCoverage.Gaps must be non-nil")
	}
	// No PR scan exists — baseline gaps must appear so the CBOM is honest.
	if len(gaps) != 1 {
		t.Fatalf("firstrun-only: want 1 baseline gap, got %d", len(gaps))
	}
	if gaps[0].Path != "src/bigfile.go" {
		t.Errorf("firstrun-only: got gap path %q, want src/bigfile.go", gaps[0].Path)
	}
	if cbom.ScanCoverage.NotScannedCount != 1 {
		t.Errorf("NotScannedCount: want 1, got %d", cbom.ScanCoverage.NotScannedCount)
	}
}

// TestBaselineScan_TASSSincePopulates verifies that a firstrun baseline scan
// (scan_kind='baseline') correctly populates tass_since for a repo that has
// no PR scans yet. Before OQ-19, tass_since was nil for these repos (OQ-19 / D-52).
func TestBaselineScan_TASSSincePopulates(t *testing.T) {
	ctx := context.Background()
	s := openCBOMTestStore(t)
	repoID := seedCBOMRepo(t, s)

	baselineTime := time.Now().UTC().Add(-30 * time.Minute).Truncate(time.Second)
	_ = s.SaveBaselineScan(ctx, storage.ScanResult{
		ID: "scan-init-99", RepoID: repoID, InstallationID: 1,
		HeadBranch: "main", CommitSHA: "sha-init",
		ScannedAt: baselineTime,
	})
	// No PR scans — baseline is the only scan.

	cbom, err := server.BuildCBOM(ctx, s, repoID, "cbom-org/app")
	if err != nil {
		t.Fatalf("BuildCBOM: %v", err)
	}
	if cbom.TASSSince == nil {
		t.Fatal("tass_since must be non-nil for a repo with a baseline scan (OQ-19)")
	}
	diff := cbom.TASSSince.Sub(baselineTime)
	if diff < 0 {
		diff = -diff
	}
	if diff > 2*time.Second {
		t.Errorf("tass_since: want ~%v (baseline scanned_at), got %v", baselineTime, cbom.TASSSince)
	}
}

// --- During-window reader tests (UU-3) ---
// All three tests call BuildCBOM while the baseline is NOT yet finalized.
// They assert the CBOM carries a non-empty BaselineStatus (not phantom-clean).

// TestBuildCBOM_BaselinePending verifies that a repo whose baseline scan is in
// status='pending' (unclaimed, last_progress_at IS NULL) surfaces that fact in
// the CBOM so callers don't treat empty capabilities as a confirmed-clean signal.
func TestBuildCBOM_BaselinePending(t *testing.T) {
	ctx := context.Background()
	s := openCBOMTestStore(t)
	repoID := seedCBOMRepo(t, s)

	_ = s.SaveBaselineScan(ctx, storage.ScanResult{
		ID: "scan-pending-99", RepoID: repoID, InstallationID: 1,
		HeadBranch: "main", CommitSHA: "sha-pending",
		ScannedAt: time.Now().UTC(),
	})
	// No ClaimBaseline call → last_progress_at IS NULL → status="pending".

	cbom, err := server.BuildCBOM(ctx, s, repoID, "cbom-org/app")
	if err != nil {
		t.Fatalf("BuildCBOM during pending baseline: %v", err)
	}
	if cbom.BaselineStatus != "pending" {
		t.Errorf("BaselineStatus: want %q, got %q", "pending", cbom.BaselineStatus)
	}
	if cbom.ScanCoverage.Scope != "baseline_in_progress" {
		t.Errorf("ScanCoverage.Scope: want %q, got %q", "baseline_in_progress", cbom.ScanCoverage.Scope)
	}
	// Capabilities must be an empty slice, not nil — and zero length is correct
	// (baseline not yet complete). The key invariant is BaselineStatus != "".
	if cbom.Capabilities == nil {
		t.Error("Capabilities must be a non-nil empty slice, not nil")
	}
}

// TestBuildCBOM_BaselineInProgress verifies that a claimed (in-progress) baseline
// is also surfaced in the CBOM as a non-clean signal (UU-3 second window state).
func TestBuildCBOM_BaselineInProgress(t *testing.T) {
	ctx := context.Background()
	s := openCBOMTestStore(t)
	repoID := seedCBOMRepo(t, s)

	_ = s.SaveBaselineScan(ctx, storage.ScanResult{
		ID: "scan-inprog-99", RepoID: repoID, InstallationID: 1,
		HeadBranch: "main", CommitSHA: "sha-inprog",
		ScannedAt: time.Now().UTC(),
	})
	// Claim to transition to in_progress (last_progress_at IS NOT NULL).
	ok, err := s.ClaimBaseline(ctx, "scan-inprog-99")
	if err != nil || !ok {
		t.Fatalf("ClaimBaseline: ok=%v err=%v", ok, err)
	}

	cbom, err := server.BuildCBOM(ctx, s, repoID, "cbom-org/app")
	if err != nil {
		t.Fatalf("BuildCBOM during in_progress baseline: %v", err)
	}
	if cbom.BaselineStatus != "in_progress" {
		t.Errorf("BaselineStatus: want %q, got %q", "in_progress", cbom.BaselineStatus)
	}
	if cbom.ScanCoverage.Scope != "baseline_in_progress" {
		t.Errorf("ScanCoverage.Scope: want %q, got %q", "baseline_in_progress", cbom.ScanCoverage.Scope)
	}
}

// TestBuildCBOM_BaselineComplete verifies that a finalized baseline does NOT
// pollute the CBOM with a BaselineStatus field (omitempty, clean output).
func TestBuildCBOM_BaselineComplete(t *testing.T) {
	ctx := context.Background()
	s := openCBOMTestStore(t)
	repoID := seedCBOMRepo(t, s)

	_ = s.SaveBaselineScan(ctx, storage.ScanResult{
		ID: "scan-done-99", RepoID: repoID, InstallationID: 1,
		HeadBranch: "main", CommitSHA: "sha-done",
		ScannedAt: time.Now().UTC(),
	})
	if ok, err := s.ClaimBaseline(ctx, "scan-done-99"); err != nil || !ok {
		t.Fatalf("ClaimBaseline: ok=%v err=%v", ok, err)
	}
	if err := s.FinalizeBaseline(ctx, "scan-done-99", nil, nil); err != nil {
		t.Fatalf("FinalizeBaseline: %v", err)
	}

	cbom, err := server.BuildCBOM(ctx, s, repoID, "cbom-org/app")
	if err != nil {
		t.Fatalf("BuildCBOM after complete baseline: %v", err)
	}
	if cbom.BaselineStatus != "" {
		t.Errorf("BaselineStatus: want empty (omitempty), got %q", cbom.BaselineStatus)
	}
	if cbom.ScanCoverage.Scope == "baseline_in_progress" {
		t.Errorf("ScanCoverage.Scope: must not be baseline_in_progress after finalization")
	}
}

// --- helpers ---

func assertCBOMEntry(t *testing.T, byID map[string]server.CBOMEntry, capID, wantStatus, wantLogin string) server.CBOMEntry {
	t.Helper()
	e, ok := byID[capID]
	if !ok {
		t.Errorf("cap %q not found in CBOM", capID)
		return server.CBOMEntry{}
	}
	if e.Status != wantStatus {
		t.Errorf("cap %q: want status=%q, got %q", capID, wantStatus, e.Status)
	}
	if e.AuthorizedBy == nil {
		t.Errorf("cap %q: authorized_by must not be null (expected %q)", capID, wantLogin)
	} else if *e.AuthorizedBy != wantLogin {
		t.Errorf("cap %q: authorized_by: want %q, got %q", capID, wantLogin, *e.AuthorizedBy)
	}
	return e
}

func assertCBOMNullAuth(t *testing.T, byID map[string]server.CBOMEntry, capID, wantStatus string) server.CBOMEntry {
	t.Helper()
	e, ok := byID[capID]
	if !ok {
		t.Errorf("cap %q not found in CBOM", capID)
		return server.CBOMEntry{}
	}
	if e.Status != wantStatus {
		t.Errorf("cap %q: want status=%q, got %q", capID, wantStatus, e.Status)
	}
	if e.AuthorizedBy != nil {
		t.Errorf("cap %q: authorized_by must be null, got %q", capID, *e.AuthorizedBy)
	}
	return e
}
