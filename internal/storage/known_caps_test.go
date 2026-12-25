package storage_test

import (
	"context"
	"testing"
	"time"

	"github.com/tass-security/tass/internal/storage"
	"github.com/tass-security/tass/pkg/contracts"
)

// seedKnownCapsRepo creates a minimal installation + repository fixture.
func seedKnownCapsRepo(t *testing.T, s *storage.SQLiteStore, repoID int64) {
	t.Helper()
	ctx := context.Background()
	_ = s.UpsertInstallation(ctx, storage.Installation{
		ID: 1, AccountLogin: "org", AccountType: "Organization",
	})
	_ = s.UpsertRepository(ctx, storage.Repository{
		ID: repoID, InstallationID: 1, FullName: "org/repo",
		DefaultBranch: "main", CreatedAt: time.Now().UTC(),
	})
}

// saveMergedScan creates a scan and immediately marks it merged.
// Returns the scan ID.
func saveMergedScan(t *testing.T, s *storage.SQLiteStore, repoID int64, scanID string, prNum int) {
	t.Helper()
	ctx := context.Background()
	_ = s.SaveScan(ctx, storage.ScanResult{
		ID: scanID, RepoID: repoID, PRNumber: prNum,
		CommitSHA: "sha-merged", BaseSHA: "base",
		ScannedAt: time.Now().UTC(), Status: storage.StatusPending,
		Capabilities: []contracts.Capability{},
	})
	_ = s.UpdateScanMerged(ctx, repoID, prNum)
}

// saveAbandonedScan creates a scan and does NOT mark it merged (pr_merged = 0).
func saveAbandonedScan(t *testing.T, s *storage.SQLiteStore, repoID int64, scanID string, prNum int) {
	t.Helper()
	ctx := context.Background()
	_ = s.SaveScan(ctx, storage.ScanResult{
		ID: scanID, RepoID: repoID, PRNumber: prNum,
		CommitSHA: "sha-abandoned", BaseSHA: "base",
		ScannedAt: time.Now().UTC(), Status: storage.StatusPending,
		Capabilities: []contracts.Capability{},
	})
	// pr_merged stays 0 — abandoned PR
}

// --- W-2 acceptance tests ---

// TestGetKnownCapIDs_MergedDecision: a confirm decision on a MERGED PR makes
// the cap known. It must not appear in GetKnownCapIDs's complement (novel set).
func TestGetKnownCapIDs_MergedDecision(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	const repoID = 100
	seedKnownCapsRepo(t, s, repoID)
	saveMergedScan(t, s, repoID, "scan-m1", 1)

	_ = s.SaveDecision(ctx, storage.VerificationDecision{
		ID: "dec-confirm", ScanID: "scan-m1", CapabilityID: "cap:go:openai/openai-go",
		Decision:  contracts.DecisionConfirm,
		DecidedBy: "alice", DecidedAt: time.Now().UTC(),
	})

	known, err := s.GetKnownCapIDs(ctx, repoID)
	if err != nil {
		t.Fatalf("GetKnownCapIDs: %v", err)
	}
	if _, ok := known["cap:go:openai/openai-go"]; !ok {
		t.Error("merged confirm decision: cap should be in known set, was absent")
	}
}

// TestGetKnownCapIDs_AbandonedDecision: a confirm decision on an ABANDONED PR
// (pr_merged = 0) must NOT make the cap known. Cap must surface as novel.
func TestGetKnownCapIDs_AbandonedDecision(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	const repoID = 101
	seedKnownCapsRepo(t, s, repoID)
	saveAbandonedScan(t, s, repoID, "scan-a1", 1)

	_ = s.SaveDecision(ctx, storage.VerificationDecision{
		ID: "dec-abandon", ScanID: "scan-a1", CapabilityID: "cap:go:sneaky/llm-client",
		Decision:  contracts.DecisionConfirm,
		DecidedBy: "bob", DecidedAt: time.Now().UTC(),
	})

	known, err := s.GetKnownCapIDs(ctx, repoID)
	if err != nil {
		t.Fatalf("GetKnownCapIDs: %v", err)
	}
	if _, ok := known["cap:go:sneaky/llm-client"]; ok {
		t.Error("abandoned PR decision: cap must NOT be in known set; silent approval carry-over (D-19)")
	}
	if len(known) != 0 {
		t.Errorf("expected empty known set for all-abandoned repo, got %d entries", len(known))
	}
}

// TestGetKnownCapIDs_InitRow: a CRS row with source='init' makes the cap
// known regardless of whether any decision exists.
func TestGetKnownCapIDs_InitRow(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	const repoID = 102
	seedKnownCapsRepo(t, s, repoID)

	if err := s.SeedCRSInit(ctx, repoID, []storage.CRSSeedEntry{
		{CapID: "cap:go:aws/aws-sdk-go", Name: "aws-sdk-go", Category: "external_dependency", DetectionLayer: "layer0_dependency", Confidence: 1.0},
	}, time.Now()); err != nil {
		t.Fatalf("SeedCRSInit: %v", err)
	}

	known, err := s.GetKnownCapIDs(ctx, repoID)
	if err != nil {
		t.Fatalf("GetKnownCapIDs: %v", err)
	}
	if _, ok := known["cap:go:aws/aws-sdk-go"]; !ok {
		t.Error("source='init' CRS row: cap should be in known set, was absent")
	}
}

// TestGetKnownCapIDs_AllThree: merged decision, init row, and abandoned decision
// in the same repo. Only the merged and init caps are known; the abandoned cap
// surfaces as novel.
func TestGetKnownCapIDs_AllThree(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	const repoID = 103
	seedKnownCapsRepo(t, s, repoID)

	// Merged PR decision — cap-A should be known
	saveMergedScan(t, s, repoID, "scan-all-m", 1)
	_ = s.SaveDecision(ctx, storage.VerificationDecision{
		ID: "dec-A", ScanID: "scan-all-m", CapabilityID: "cap-A",
		Decision: contracts.DecisionConfirm, DecidedBy: "alice", DecidedAt: time.Now().UTC(),
	})

	// Init row — cap-B should be known
	if err := s.SeedCRSInit(ctx, repoID, []storage.CRSSeedEntry{
		{CapID: "cap-B", Name: "cap-B", Category: "external_dependency", DetectionLayer: "layer0_dependency", Confidence: 1.0},
	}, time.Now()); err != nil {
		t.Fatalf("SeedCRSInit: %v", err)
	}

	// Abandoned PR decision — cap-C must NOT be known
	saveAbandonedScan(t, s, repoID, "scan-all-a", 2)
	_ = s.SaveDecision(ctx, storage.VerificationDecision{
		ID: "dec-C", ScanID: "scan-all-a", CapabilityID: "cap-C",
		Decision: contracts.DecisionConfirm, DecidedBy: "carol", DecidedAt: time.Now().UTC(),
	})

	known, err := s.GetKnownCapIDs(ctx, repoID)
	if err != nil {
		t.Fatalf("GetKnownCapIDs: %v", err)
	}

	if _, ok := known["cap-A"]; !ok {
		t.Error("cap-A (merged decision): should be known")
	}
	if _, ok := known["cap-B"]; !ok {
		t.Error("cap-B (init row): should be known")
	}
	if _, ok := known["cap-C"]; ok {
		t.Error("cap-C (abandoned PR decision): must NOT be known — silent carry-over (D-19)")
	}
	if len(known) != 2 {
		t.Errorf("expected 2 known caps, got %d: %v", len(known), known)
	}
}

// TestGetKnownCapIDs_RevertedDecisionFromMergedPR: a revert decision on a
// merged PR keeps the cap in the known set (prevents it from re-surfacing as
// novel; it appears as Group C reverted_present instead).
func TestGetKnownCapIDs_RevertedDecisionFromMergedPR(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	const repoID = 104
	seedKnownCapsRepo(t, s, repoID)
	saveMergedScan(t, s, repoID, "scan-rev", 1)

	_ = s.SaveDecision(ctx, storage.VerificationDecision{
		ID: "dec-rev", ScanID: "scan-rev", CapabilityID: "cap:net:http.Get",
		Decision: contracts.DecisionRevert, DecidedBy: "alice", DecidedAt: time.Now().UTC(),
	})

	known, err := s.GetKnownCapIDs(ctx, repoID)
	if err != nil {
		t.Fatalf("GetKnownCapIDs: %v", err)
	}
	if _, ok := known["cap:net:http.Get"]; !ok {
		t.Error("reverted cap from merged PR: must stay in known set to route to Group C, not novel")
	}
}

// TestCRSSeedingNeeded_NewRepo: a repo with no scans reports hasScans=false.
// Seeding must not fire for brand-new repos.
func TestCRSSeedingNeeded_NewRepo(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	const repoID = 200
	seedKnownCapsRepo(t, s, repoID)

	hasScans, hasInit, err := s.CRSSeedingNeeded(ctx, repoID)
	if err != nil {
		t.Fatalf("CRSSeedingNeeded: %v", err)
	}
	if hasScans {
		t.Error("new repo: hasScans should be false")
	}
	_ = hasInit // irrelevant when hasScans=false
}

// TestCRSSeedingNeeded_PriorScansNoInitRows: a pre-T-4b repo with scans but
// no source='init' CRS rows must trigger seeding.
func TestCRSSeedingNeeded_PriorScansNoInitRows(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	const repoID = 201
	seedKnownCapsRepo(t, s, repoID)
	saveMergedScan(t, s, repoID, "scan-old", 1) // prior scan, no CRS init rows

	hasScans, hasInit, err := s.CRSSeedingNeeded(ctx, repoID)
	if err != nil {
		t.Fatalf("CRSSeedingNeeded: %v", err)
	}
	if !hasScans {
		t.Error("repo with scans: hasScans should be true")
	}
	if hasInit {
		t.Error("repo with no init rows: hasInit should be false")
	}
}

// TestCRSSeedingNeeded_AfterSeeding: once SeedCRSInit runs, CRSSeedingNeeded
// reports hasInit=true and seeding must not fire again.
func TestCRSSeedingNeeded_AfterSeeding(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	const repoID = 202
	seedKnownCapsRepo(t, s, repoID)
	saveMergedScan(t, s, repoID, "scan-seeded", 1)

	if err := s.SeedCRSInit(ctx, repoID, []storage.CRSSeedEntry{
		{CapID: "cap:go:aws/aws-sdk-go", Name: "aws-sdk-go", Category: "external_dependency", DetectionLayer: "layer0_dependency", Confidence: 1.0},
	}, time.Now()); err != nil {
		t.Fatalf("SeedCRSInit: %v", err)
	}

	hasScans, hasInit, err := s.CRSSeedingNeeded(ctx, repoID)
	if err != nil {
		t.Fatalf("CRSSeedingNeeded: %v", err)
	}
	if !hasScans {
		t.Error("hasScans should be true")
	}
	if !hasInit {
		t.Error("after SeedCRSInit: hasInit should be true — seeding must not re-fire")
	}
}

// TestCRSSeedingNeeded_DecisionsExistButNoInitRows: a repo with merged decisions
// but no source='init' rows (partial baseline loss, U-8) must still trigger
// seeding. Condition is on init rows, not on total known set size.
func TestCRSSeedingNeeded_DecisionsExistButNoInitRows(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	const repoID = 203
	seedKnownCapsRepo(t, s, repoID)
	saveMergedScan(t, s, repoID, "scan-dec", 1)

	// A merged decision exists — GetKnownCapIDs would return non-empty.
	// But no source='init' rows exist — seeding must still fire.
	_ = s.SaveDecision(ctx, storage.VerificationDecision{
		ID: "dec-existing", ScanID: "scan-dec", CapabilityID: "cap-known",
		Decision: contracts.DecisionConfirm, DecidedBy: "alice", DecidedAt: time.Now().UTC(),
	})

	hasScans, hasInit, err := s.CRSSeedingNeeded(ctx, repoID)
	if err != nil {
		t.Fatalf("CRSSeedingNeeded: %v", err)
	}
	if !hasScans {
		t.Error("hasScans should be true")
	}
	if hasInit {
		t.Error("no source='init' rows: hasInit must be false even when decisions exist (U-8 partial baseline loss)")
	}
}
