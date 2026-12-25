package server_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/tass-security/tass/internal/server"
	"github.com/tass-security/tass/internal/storage"
	"github.com/tass-security/tass/pkg/contracts"
)

// Test2 (EEE-1): Transitive caps written with source='lockfile_introduction' must
// appear as "baselined_unreviewed" in the CBOM, NOT "unreviewed_merged".
// This is because GetKnownCapIDs now includes lockfile_introduction in the UNION.
func TestBuildCBOM_LockfileIntroductionBaselinesTransitiveCaps(t *testing.T) {
	ctx := context.Background()
	s := openCBOMTestStore(t)
	repoID := seedCBOMRepo(t, s)

	now := time.Now().UTC()
	sha := "lockfile-sha1"

	// Set up a transitive cap from a lockfile introduction.
	transitiveCap := contracts.Capability{
		ID:         "dep:pypi:boto3",
		Name:       "boto3",
		Category:   contracts.CatExternalDep,
		Source:     contracts.LayerDependency,
		Confidence: 0.70,
		Location:   contracts.CodeLocation{File: "poetry.lock"},
	}

	// Simulate a PR scan where the lockfile was introduced (source='lockfile_introduction').
	// This must be written to CRS BEFORE the scan write (first-writer-wins).
	if err := s.PopulateCRS(ctx, repoID, sha, []contracts.Capability{transitiveCap}, "lockfile_introduction"); err != nil {
		t.Fatalf("PopulateCRS lockfile_introduction: %v", err)
	}
	if err := s.UpsertCapabilityMetadata(ctx, repoID, []contracts.Capability{transitiveCap}, sha, "lockfile_introduction"); err != nil {
		t.Fatalf("UpsertCapabilityMetadata: %v", err)
	}

	// Write a scan that includes this cap in the diff set (merged scan).
	scan := storage.ScanResult{
		ID: "scan-lock-intro", RepoID: repoID, PRNumber: 10,
		CommitSHA: sha, BaseSHA: "base-sha",
		ScannedAt: now, Status: storage.StatusPending,
		Capabilities: []contracts.Capability{transitiveCap}, NovelCount: 1,
	}
	if err := s.SaveScan(ctx, scan); err != nil {
		t.Fatalf("SaveScan: %v", err)
	}
	if err := s.SaveScanCapabilityIDs(ctx, scan.ID, scan.Capabilities); err != nil {
		t.Fatalf("SaveScanCapabilityIDs: %v", err)
	}
	// Also overwrite with scan source (first-writer-wins means lockfile_introduction wins).
	_ = s.PopulateCRS(ctx, repoID, sha, []contracts.Capability{transitiveCap}, "scan")
	if err := s.UpdateScanMerged(ctx, repoID, 10); err != nil {
		t.Fatalf("UpdateScanMerged: %v", err)
	}

	cbom, err := server.BuildCBOM(ctx, s, repoID, "cbom-org/app")
	if err != nil {
		t.Fatalf("BuildCBOM: %v", err)
	}

	byID := make(map[string]server.CBOMEntry)
	for _, e := range cbom.Capabilities {
		byID[e.ID] = e
	}

	entry, ok := byID["dep:pypi:boto3"]
	if !ok {
		t.Fatal("expected dep:pypi:boto3 in CBOM")
	}

	// Must be baselined_unreviewed (from lockfile_introduction in known set),
	// NOT unreviewed_merged.
	if entry.Status != "baselined_unreviewed" {
		t.Errorf("status: got %q, want baselined_unreviewed (EEE-1: lockfile_introduction must be treated as init-baselined)",
			entry.Status)
	}
}

// Test3 (FFF-1): After MarkEvidenceLapsed is called, BuildCBOM should set
// Note = "evidence lapsed — lockfile removed; presence no longer verifiable".
func TestBuildCBOM_MarkEvidenceLapsed_OverridesNote(t *testing.T) {
	ctx := context.Background()
	s := openCBOMTestStore(t)
	repoID := seedCBOMRepo(t, s)

	sha := "lapsed-sha1"
	now := time.Now().UTC()

	// Set up a confirmed transitive cap.
	transitiveCap := contracts.Capability{
		ID:         "dep:pypi:boto3",
		Name:       "boto3",
		Category:   contracts.CatExternalDep,
		Source:     contracts.LayerDependency,
		Confidence: 0.70,
	}
	_ = s.PopulateCRS(ctx, repoID, sha, []contracts.Capability{transitiveCap}, "scan")
	_ = s.UpsertCapabilityMetadata(ctx, repoID, []contracts.Capability{transitiveCap}, sha, "scan")

	scan := storage.ScanResult{
		ID: "scan-lapsed", RepoID: repoID, PRNumber: 11,
		CommitSHA: sha, BaseSHA: "base-sha",
		ScannedAt: now, Status: storage.StatusPending,
		Capabilities: []contracts.Capability{transitiveCap}, NovelCount: 1,
	}
	_ = s.SaveScan(ctx, scan)
	_ = s.SaveScanCapabilityIDs(ctx, scan.ID, scan.Capabilities)
	_ = s.SaveDecision(ctx, storage.VerificationDecision{
		ID: "d-lapsed", ScanID: scan.ID, CapabilityID: transitiveCap.ID,
		Decision: contracts.DecisionConfirm, DecidedBy: "alice", DecidedAt: now.Add(-time.Minute),
	})
	_ = s.UpdateScanMerged(ctx, repoID, 11)

	// Mark evidence as lapsed (lockfile was removed).
	if err := s.MarkEvidenceLapsed(ctx, repoID, "dep:pypi:", now); err != nil {
		t.Fatalf("MarkEvidenceLapsed: %v", err)
	}

	cbom, err := server.BuildCBOM(ctx, s, repoID, "cbom-org/app")
	if err != nil {
		t.Fatalf("BuildCBOM: %v", err)
	}

	byID := make(map[string]server.CBOMEntry)
	for _, e := range cbom.Capabilities {
		byID[e.ID] = e
	}

	entry, ok := byID["dep:pypi:boto3"]
	if !ok {
		t.Fatal("expected dep:pypi:boto3 in CBOM")
	}

	if !strings.Contains(entry.Note, "evidence lapsed") {
		t.Errorf("Note: got %q, want to contain 'evidence lapsed' (FFF-1)", entry.Note)
	}
}

// Test4: A GapTransitiveUnanalyzed gap should appear in ScanCoverage.Gaps.
func TestBuildCBOM_GapTransitiveUnanalyzed_AppearsInScanCoverage(t *testing.T) {
	ctx := context.Background()
	s := openCBOMTestStore(t)
	repoID := seedCBOMRepo(t, s)

	now := time.Now().UTC()

	scan := storage.ScanResult{
		ID: "scan-gap-transitive", RepoID: repoID, PRNumber: 12,
		CommitSHA: "sha-tua", BaseSHA: "base",
		ScannedAt: now, Status: storage.StatusPending,
		Capabilities: []contracts.Capability{}, NovelCount: 0,
	}
	_ = s.SaveScan(ctx, scan)
	_ = s.UpdateScanMerged(ctx, repoID, 12)

	// Save a GapTransitiveUnanalyzed gap.
	gaps := []contracts.CoverageGap{
		{
			Path:   "python",
			Ref:    "sha-tua",
			Reason: "poetry.lock absent — Python transitive dependencies unanalyzed",
			Kind:   contracts.GapTransitiveUnanalyzed,
		},
	}
	if err := s.SaveCoverageGaps(ctx, scan.ID, gaps); err != nil {
		t.Fatalf("SaveCoverageGaps: %v", err)
	}

	cbom, err := server.BuildCBOM(ctx, s, repoID, "cbom-org/app")
	if err != nil {
		t.Fatalf("BuildCBOM: %v", err)
	}

	found := false
	for _, g := range cbom.ScanCoverage.Gaps {
		if g.Kind == contracts.GapTransitiveUnanalyzed {
			found = true
			if g.Path != "python" {
				t.Errorf("gap path: got %q, want python", g.Path)
			}
			break
		}
	}
	if !found {
		t.Errorf("expected GapTransitiveUnanalyzed in ScanCoverage.Gaps; got %v", cbom.ScanCoverage.Gaps)
	}
}

// Test7: A transitive dep cap (Confidence 0.70, Source=LayerDependency) should
// have Note = "indirect/transitive dependency" in the CBOM (DDD-3).
func TestBuildCBOM_TransitiveDepNote(t *testing.T) {
	ctx := context.Background()
	s := openCBOMTestStore(t)
	repoID := seedCBOMRepo(t, s)

	sha := "transitive-note-sha"
	now := time.Now().UTC()

	// Transitive dep at 0.70 confidence.
	transitiveCap := contracts.Capability{
		ID:         "dep:pypi:urllib3",
		Name:       "urllib3",
		Category:   contracts.CatExternalDep,
		Source:     contracts.LayerDependency,
		Confidence: 0.70,
	}
	_ = s.PopulateCRS(ctx, repoID, sha, []contracts.Capability{transitiveCap}, "init")
	_ = s.UpsertCapabilityMetadata(ctx, repoID, []contracts.Capability{transitiveCap}, sha, "init")

	scan := storage.ScanResult{
		ID: "scan-trans-note", RepoID: repoID, PRNumber: 13,
		CommitSHA: sha, BaseSHA: "base-sha",
		ScannedAt: now, Status: storage.StatusPending,
		Capabilities: []contracts.Capability{transitiveCap}, NovelCount: 1,
	}
	_ = s.SaveScan(ctx, scan)
	_ = s.SaveScanCapabilityIDs(ctx, scan.ID, scan.Capabilities)
	_ = s.UpdateScanMerged(ctx, repoID, 13)

	cbom, err := server.BuildCBOM(ctx, s, repoID, "cbom-org/app")
	if err != nil {
		t.Fatalf("BuildCBOM: %v", err)
	}

	byID := make(map[string]server.CBOMEntry)
	for _, e := range cbom.Capabilities {
		byID[e.ID] = e
	}

	entry, ok := byID["dep:pypi:urllib3"]
	if !ok {
		t.Fatal("expected dep:pypi:urllib3 in CBOM")
	}
	if entry.Note != "indirect/transitive dependency" {
		t.Errorf("Note: got %q, want indirect/transitive dependency (DDD-3)", entry.Note)
	}
}

// Test8: A transitive dep cap from a lockfile should have empty Endpoints and
// Source = LayerDependency. No unanalyzed_reach classification possible.
func TestBuildCBOM_TransitiveDepCapAttributes(t *testing.T) {
	ctx := context.Background()
	s := openCBOMTestStore(t)
	repoID := seedCBOMRepo(t, s)

	sha := "transitive-attrs-sha"
	now := time.Now().UTC()

	// Transitive dep — no Endpoints (dep layer, not AST).
	transitiveCap := contracts.Capability{
		ID:         "dep:npm:lodash",
		Name:       "lodash",
		Category:   contracts.CatExternalDep,
		Source:     contracts.LayerDependency,
		Confidence: 0.70,
		Location:   contracts.CodeLocation{File: "package-lock.json"},
		Endpoints:  nil,
	}
	_ = s.PopulateCRS(ctx, repoID, sha, []contracts.Capability{transitiveCap}, "init")
	_ = s.UpsertCapabilityMetadata(ctx, repoID, []contracts.Capability{transitiveCap}, sha, "init")

	scan := storage.ScanResult{
		ID: "scan-trans-attrs", RepoID: repoID, PRNumber: 14,
		CommitSHA: sha, BaseSHA: "base-sha",
		ScannedAt: now, Status: storage.StatusPending,
		Capabilities: []contracts.Capability{transitiveCap}, NovelCount: 1,
	}
	_ = s.SaveScan(ctx, scan)
	_ = s.SaveScanCapabilityIDs(ctx, scan.ID, scan.Capabilities)
	_ = s.UpdateScanMerged(ctx, repoID, 14)

	cbom, err := server.BuildCBOM(ctx, s, repoID, "cbom-org/app")
	if err != nil {
		t.Fatalf("BuildCBOM: %v", err)
	}

	byID := make(map[string]server.CBOMEntry)
	for _, e := range cbom.Capabilities {
		byID[e.ID] = e
	}

	entry, ok := byID["dep:npm:lodash"]
	if !ok {
		t.Fatal("expected dep:npm:lodash in CBOM")
	}
	if entry.Source != contracts.LayerDependency {
		t.Errorf("Source: got %q, want %q", entry.Source, contracts.LayerDependency)
	}
	// Endpoints are not stored in CBOM entries — they live in the Capability struct.
	// Verify the entry is from the dependency layer (no AST reach data).
	if entry.Source == contracts.LayerAST {
		t.Errorf("transitive lockfile dep must have Source=LayerDependency, not LayerAST")
	}
}
