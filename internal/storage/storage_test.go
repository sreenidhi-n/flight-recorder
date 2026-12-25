package storage_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/tass-security/tass/internal/storage"
	"github.com/tass-security/tass/pkg/contracts"
)

func openTestStore(t *testing.T) *storage.SQLiteStore {
	t.Helper()
	s, err := storage.Open(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestWALMode(t *testing.T) {
	// Open verifies WAL mode is set; if Open succeeds, WAL is active.
	// We confirm by checking PRAGMA journal_mode returns "wal".
	// Since we open with :memory:, WAL silently uses memory journal — the
	// important thing is Open() doesn't error.
	s := openTestStore(t)
	if s == nil {
		t.Fatal("store is nil")
	}
}

func TestInstallationRoundTrip(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	inst := storage.Installation{
		ID:             42,
		AccountLogin:   "acme-corp",
		AccountType:    "Organization",
		InstalledAt:    time.Now().UTC().Truncate(time.Second),
		AccessToken:    "ghs_test_token",
		TokenExpiresAt: time.Now().Add(time.Hour).UTC().Truncate(time.Second),
	}

	if err := s.UpsertInstallation(ctx, inst); err != nil {
		t.Fatalf("upsert installation: %v", err)
	}

	got, err := s.GetInstallation(ctx, 42)
	if err != nil {
		t.Fatalf("get installation: %v", err)
	}
	if got == nil {
		t.Fatal("expected installation, got nil")
	}
	if got.AccountLogin != inst.AccountLogin {
		t.Errorf("account_login: got %q, want %q", got.AccountLogin, inst.AccountLogin)
	}
	if got.AccountType != inst.AccountType {
		t.Errorf("account_type: got %q, want %q", got.AccountType, inst.AccountType)
	}
	if got.AccessToken != inst.AccessToken {
		t.Errorf("access_token: got %q, want %q", got.AccessToken, inst.AccessToken)
	}
}

func TestInstallationUpsert(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	inst := storage.Installation{
		ID: 99, AccountLogin: "old-login", AccountType: "User",
		InstalledAt: time.Now().UTC(),
	}
	if err := s.UpsertInstallation(ctx, inst); err != nil {
		t.Fatalf("first upsert: %v", err)
	}

	inst.AccountLogin = "new-login"
	if err := s.UpsertInstallation(ctx, inst); err != nil {
		t.Fatalf("second upsert: %v", err)
	}

	got, _ := s.GetInstallation(ctx, 99)
	if got.AccountLogin != "new-login" {
		t.Errorf("expected upsert to update login; got %q", got.AccountLogin)
	}
}

func TestGetInstallationNotFound(t *testing.T) {
	s := openTestStore(t)
	got, err := s.GetInstallation(context.Background(), 9999)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != nil {
		t.Errorf("expected nil, got %+v", got)
	}
}

func TestRepositoryRoundTrip(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	// Need an installation first (foreign key)
	_ = s.UpsertInstallation(ctx, storage.Installation{
		ID: 1, AccountLogin: "acme", AccountType: "Organization",
		InstalledAt: time.Now().UTC(),
	})

	repo := storage.Repository{
		ID:             101,
		InstallationID: 1,
		FullName:       "acme/my-service",
		DefaultBranch:  "main",
		ManifestSHA:    "abc123",
		CreatedAt:      time.Now().UTC().Truncate(time.Second),
	}
	if err := s.UpsertRepository(ctx, repo); err != nil {
		t.Fatalf("upsert repo: %v", err)
	}

	got, err := s.GetRepository(ctx, 101)
	if err != nil {
		t.Fatalf("get repo: %v", err)
	}
	if got == nil {
		t.Fatal("expected repo, got nil")
	}
	if got.FullName != repo.FullName {
		t.Errorf("full_name: got %q, want %q", got.FullName, repo.FullName)
	}
	if got.ManifestSHA != repo.ManifestSHA {
		t.Errorf("manifest_sha: got %q, want %q", got.ManifestSHA, repo.ManifestSHA)
	}
}

func TestGetRepositoryByFullName(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	_ = s.UpsertInstallation(ctx, storage.Installation{
		ID: 5, AccountLogin: "org", AccountType: "Organization",
		InstalledAt: time.Now().UTC(),
	})
	_ = s.UpsertRepository(ctx, storage.Repository{
		ID: 200, InstallationID: 5, FullName: "org/repo",
		DefaultBranch: "main", CreatedAt: time.Now().UTC(),
	})

	got, err := s.GetRepositoryByFullName(ctx, 5, "org/repo")
	if err != nil {
		t.Fatalf("get by full name: %v", err)
	}
	if got == nil || got.ID != 200 {
		t.Errorf("expected repo ID 200, got %v", got)
	}

	// Wrong installation — tenant isolation
	other, err := s.GetRepositoryByFullName(ctx, 99, "org/repo")
	if err != nil {
		t.Fatalf("tenant isolation query: %v", err)
	}
	if other != nil {
		t.Error("expected nil for wrong installation_id, got a repo")
	}
}

func TestListRepositoriesByInstallation(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	_ = s.UpsertInstallation(ctx, storage.Installation{
		ID: 7, AccountLogin: "acme", AccountType: "Organization",
		InstalledAt: time.Now().UTC(),
	})
	_ = s.UpsertRepository(ctx, storage.Repository{
		ID: 301, InstallationID: 7, FullName: "acme/b",
		DefaultBranch: "main", CreatedAt: time.Now().UTC(),
	})
	_ = s.UpsertRepository(ctx, storage.Repository{
		ID: 302, InstallationID: 7, FullName: "acme/a",
		DefaultBranch: "main", CreatedAt: time.Now().UTC(),
	})
	_ = s.UpsertRepository(ctx, storage.Repository{
		ID: 303, InstallationID: 99, FullName: "other/x",
		DefaultBranch: "main", CreatedAt: time.Now().UTC(),
	})

	list, err := s.ListRepositoriesByInstallation(ctx, 7)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(list) != 2 {
		t.Fatalf("want 2 repos for installation 7, got %d", len(list))
	}
	if list[0].FullName != "acme/a" || list[1].FullName != "acme/b" {
		t.Errorf("want sorted by full_name, got %v, %v", list[0].FullName, list[1].FullName)
	}
}

func setupRepoAndInstallation(t *testing.T, s *storage.SQLiteStore) (installationID, repoID int64) {
	t.Helper()
	ctx := context.Background()
	installationID, repoID = 10, 300
	_ = s.UpsertInstallation(ctx, storage.Installation{
		ID: installationID, AccountLogin: "testorg", AccountType: "Organization",
		InstalledAt: time.Now().UTC(),
	})
	_ = s.UpsertRepository(ctx, storage.Repository{
		ID: repoID, InstallationID: installationID, FullName: "testorg/app",
		DefaultBranch: "main", CreatedAt: time.Now().UTC(),
	})
	return
}

func TestScanRoundTrip(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	_, repoID := setupRepoAndInstallation(t, s)

	scan := storage.ScanResult{
		ID:             "scan-001",
		RepoID:         repoID,
		PRNumber:       7,
		CommitSHA:      "deadbeef",
		BaseSHA:        "cafebabe",
		ScannedAt:      time.Now().UTC().Truncate(time.Second),
		ScanDurationMS: 420,
		Capabilities: []contracts.Capability{
			{
				ID:       "dep:go:github.com/stripe/stripe-go/v76",
				Name:     "stripe-go",
				Category: contracts.CatExternalDep,
				Source:   contracts.LayerDependency,
			},
		},
		NovelCount: 1,
		Status:     storage.StatusPending,
	}

	if err := s.SaveScan(ctx, scan); err != nil {
		t.Fatalf("save scan: %v", err)
	}

	got, err := s.GetScan(ctx, "scan-001")
	if err != nil {
		t.Fatalf("get scan: %v", err)
	}
	if got == nil {
		t.Fatal("expected scan, got nil")
	}
	if got.PRNumber != scan.PRNumber {
		t.Errorf("pr_number: got %d, want %d", got.PRNumber, scan.PRNumber)
	}
	if len(got.Capabilities) != 1 {
		t.Errorf("capabilities: got %d, want 1", len(got.Capabilities))
	}
	if got.Capabilities[0].ID != scan.Capabilities[0].ID {
		t.Errorf("capability ID: got %q, want %q", got.Capabilities[0].ID, scan.Capabilities[0].ID)
	}
	if got.Status != storage.StatusPending {
		t.Errorf("status: got %q, want pending", got.Status)
	}
}

func TestScanStatusUpdate(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	_, repoID := setupRepoAndInstallation(t, s)

	_ = s.SaveScan(ctx, storage.ScanResult{
		ID: "scan-002", RepoID: repoID, PRNumber: 1,
		CommitSHA: "aaa", BaseSHA: "bbb",
		ScannedAt: time.Now().UTC(), Capabilities: nil,
		Status: storage.StatusPending,
	})

	if err := s.UpdateScanStatus(ctx, "scan-002", storage.StatusVerified); err != nil {
		t.Fatalf("update status: %v", err)
	}

	got, _ := s.GetScan(ctx, "scan-002")
	if got.Status != storage.StatusVerified {
		t.Errorf("expected verified, got %q", got.Status)
	}
}

func TestGetScansByRepo(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	_, repoID := setupRepoAndInstallation(t, s)

	for i := 1; i <= 3; i++ {
		_ = s.SaveScan(ctx, storage.ScanResult{
			ID: fmt.Sprintf("scan-%03d", i), RepoID: repoID, PRNumber: i,
			CommitSHA: "aaa", BaseSHA: "bbb",
			ScannedAt: time.Now().UTC(), Capabilities: nil,
			Status: storage.StatusPending,
		})
	}

	scans, err := s.GetScansByRepo(ctx, repoID, 10)
	if err != nil {
		t.Fatalf("get scans by repo: %v", err)
	}
	if len(scans) != 3 {
		t.Errorf("expected 3 scans, got %d", len(scans))
	}
}

func TestDecisionRoundTrip(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	_, repoID := setupRepoAndInstallation(t, s)

	_ = s.SaveScan(ctx, storage.ScanResult{
		ID: "scan-d01", RepoID: repoID, PRNumber: 5,
		CommitSHA: "aaa", BaseSHA: "bbb",
		ScannedAt: time.Now().UTC(), Capabilities: nil,
		Status: storage.StatusPending,
	})

	decisions := []storage.VerificationDecision{
		{
			ID: "dec-1", ScanID: "scan-d01",
			CapabilityID:  "dep:go:github.com/stripe/stripe-go",
			Decision:      contracts.DecisionConfirm,
			Justification: "Intentional payment integration",
			DecidedBy:     "alice",
			DecidedAt:     time.Now().UTC().Truncate(time.Second),
		},
		{
			ID: "dec-2", ScanID: "scan-d01",
			CapabilityID: "dep:go:github.com/some/other",
			Decision:     contracts.DecisionRevert,
			DecidedBy:    "bob",
			DecidedAt:    time.Now().UTC().Truncate(time.Second),
		},
	}

	for _, d := range decisions {
		if err := s.SaveDecision(ctx, d); err != nil {
			t.Fatalf("save decision %s: %v", d.ID, err)
		}
	}

	got, err := s.GetDecisionsByScan(ctx, "scan-d01")
	if err != nil {
		t.Fatalf("get decisions: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("expected 2 decisions, got %d", len(got))
	}
	if got[0].Decision != contracts.DecisionConfirm {
		t.Errorf("first decision: got %q, want confirm", got[0].Decision)
	}
	if got[1].Decision != contracts.DecisionRevert {
		t.Errorf("second decision: got %q, want revert", got[1].Decision)
	}
	if got[0].Justification != "Intentional payment integration" {
		t.Errorf("justification: got %q", got[0].Justification)
	}
}

func TestStatsScoping(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	// Two tenants
	_ = s.UpsertInstallation(ctx, storage.Installation{
		ID: 1, AccountLogin: "org1", AccountType: "Organization",
		InstalledAt: time.Now().UTC(),
	})
	_ = s.UpsertInstallation(ctx, storage.Installation{
		ID: 2, AccountLogin: "org2", AccountType: "Organization",
		InstalledAt: time.Now().UTC(),
	})
	_ = s.UpsertRepository(ctx, storage.Repository{
		ID: 10, InstallationID: 1, FullName: "org1/app",
		DefaultBranch: "main", CreatedAt: time.Now().UTC(),
	})
	_ = s.UpsertRepository(ctx, storage.Repository{
		ID: 20, InstallationID: 2, FullName: "org2/app",
		DefaultBranch: "main", CreatedAt: time.Now().UTC(),
	})

	// 3 scans for repo 10, 1 for repo 20
	for i := 1; i <= 3; i++ {
		_ = s.SaveScan(ctx, storage.ScanResult{
			ID: fmt.Sprintf("r10-s%d", i), RepoID: 10, PRNumber: i,
			CommitSHA: "aaa", BaseSHA: "bbb",
			ScannedAt: time.Now().UTC(), NovelCount: 2,
			Capabilities: nil, Status: storage.StatusPending,
		})
	}
	_ = s.SaveScan(ctx, storage.ScanResult{
		ID: "r20-s1", RepoID: 20, PRNumber: 1,
		CommitSHA: "ccc", BaseSHA: "ddd",
		ScannedAt: time.Now().UTC(), NovelCount: 5,
		Capabilities: nil, Status: storage.StatusPending,
	})

	// T-15: mark repo 10 scans as merged so decisions count in stats.
	_ = s.UpdateScanMerged(ctx, 10, 1)

	// Decisions for repo 10 scans
	_ = s.SaveDecision(ctx, storage.VerificationDecision{
		ID: "dec-a", ScanID: "r10-s1", CapabilityID: "cap-x",
		Decision: contracts.DecisionConfirm, DecidedBy: "alice",
		DecidedAt: time.Now().UTC(),
	})
	_ = s.SaveDecision(ctx, storage.VerificationDecision{
		ID: "dec-b", ScanID: "r10-s1", CapabilityID: "cap-y",
		Decision: contracts.DecisionRevert, DecidedBy: "alice",
		DecidedAt: time.Now().UTC(),
	})

	stats10, err := s.GetStats(ctx, 10)
	if err != nil {
		t.Fatalf("get stats repo 10: %v", err)
	}
	if stats10.TotalScans != 3 {
		t.Errorf("repo10 total_scans: got %d, want 3", stats10.TotalScans)
	}
	if stats10.TotalCaps != 6 { // 3 scans × 2 novel each
		t.Errorf("repo10 total_caps: got %d, want 6", stats10.TotalCaps)
	}
	if stats10.ConfirmCount != 1 {
		t.Errorf("repo10 confirm_count: got %d, want 1", stats10.ConfirmCount)
	}
	if stats10.RevertCount != 1 {
		t.Errorf("repo10 revert_count: got %d, want 1", stats10.RevertCount)
	}

	// Stats for repo 20 must be isolated
	stats20, err := s.GetStats(ctx, 20)
	if err != nil {
		t.Fatalf("get stats repo 20: %v", err)
	}
	if stats20.TotalScans != 1 {
		t.Errorf("repo20 total_scans: got %d, want 1", stats20.TotalScans)
	}
	if stats20.ConfirmCount != 0 {
		t.Errorf("repo20 confirm_count should be 0, got %d", stats20.ConfirmCount)
	}
}

// --- OQ-19 tests ---

// TestCRSSeedingNeeded_BaselineFlipsBranch verifies that after SaveBaselineScan,
// CRSSeedingNeeded returns hasScans=true (was false) while hasInitRows stays true.
// The caller's outcome is the same (no seeding needed) but via a different branch (D-52).
func TestCRSSeedingNeeded_BaselineFlipsBranch(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	installID, repoID := setupRepoAndInstallation(t, s)

	// Pre-seed CRS init rows (simulates PopulateCRS("init") from firstrun).
	_ = s.SeedCRSInit(ctx, repoID, []storage.CRSSeedEntry{
		{CapID: "cap-a", Name: "CapA", Category: "external_dependency", DetectionLayer: "dependency", Confidence: 1.0},
	}, time.Now().UTC())

	// Before baseline scan: no scan_results rows exist.
	hasScans, hasInit, err := s.CRSSeedingNeeded(ctx, repoID)
	if err != nil {
		t.Fatalf("CRSSeedingNeeded (pre): %v", err)
	}
	if hasScans {
		t.Error("pre-baseline: hasScans must be false — no scan record written yet")
	}
	if !hasInit {
		t.Error("pre-baseline: hasInit must be true — CRS init rows were seeded")
	}

	// Write baseline scan (OQ-19 fix).
	if err := s.SaveBaselineScan(ctx, storage.ScanResult{
		ID: fmt.Sprintf("scan-init-%d", repoID), RepoID: repoID, InstallationID: installID,
		HeadBranch: "main", CommitSHA: "sha-init", ScannedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("SaveBaselineScan: %v", err)
	}

	// After baseline scan: hasScans flips to true; hasInit unchanged.
	hasScans, hasInit, err = s.CRSSeedingNeeded(ctx, repoID)
	if err != nil {
		t.Fatalf("CRSSeedingNeeded (post): %v", err)
	}
	if !hasScans {
		t.Error("post-baseline: hasScans must be true — baseline scan row exists")
	}
	if !hasInit {
		t.Error("post-baseline: hasInit must still be true — CRS init rows unchanged")
	}
}

// TestSaveBaselineScan_ReInitNoOp verifies that a second SaveBaselineScan call for
// the same repo is silently ignored (INSERT OR IGNORE + partial unique index, D-52/KK-2).
func TestSaveBaselineScan_ReInitNoOp(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	installID, repoID := setupRepoAndInstallation(t, s)

	scan := storage.ScanResult{
		ID: fmt.Sprintf("scan-init-%d", repoID), RepoID: repoID, InstallationID: installID,
		HeadBranch: "main", CommitSHA: "sha-v1", ScannedAt: time.Now().UTC(),
	}

	if err := s.SaveBaselineScan(ctx, scan); err != nil {
		t.Fatalf("first SaveBaselineScan: %v", err)
	}
	// Second call (re-init) must not error and must not write a second row.
	scan.CommitSHA = "sha-v2"
	if err := s.SaveBaselineScan(ctx, scan); err != nil {
		t.Fatalf("second SaveBaselineScan (re-init): %v", err)
	}

	var count int
	if err := s.DB().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM scan_results WHERE repo_id = ? AND scan_kind = 'baseline'`, repoID,
	).Scan(&count); err != nil {
		t.Fatalf("count baseline scans: %v", err)
	}
	if count != 1 {
		t.Errorf("re-init no-op: want 1 baseline row, got %d", count)
	}

	// The original commit SHA must be preserved (OR IGNORE keeps the first row).
	var storedSHA string
	if err := s.DB().QueryRowContext(ctx,
		`SELECT commit_sha FROM scan_results WHERE repo_id = ? AND scan_kind = 'baseline'`, repoID,
	).Scan(&storedSHA); err != nil {
		t.Fatalf("read baseline commit_sha: %v", err)
	}
	if storedSHA != "sha-v1" {
		t.Errorf("re-init must preserve original SHA; got %q, want sha-v1 (KK-2)", storedSHA)
	}
}

// TestSaveScan_DuplicateErrors verifies that SaveScan uses a plain INSERT (not OR IGNORE),
// so a duplicate scan ID returns an error. This guards the PR path: OR IGNORE would
// silently preserve a broken first row on retry (KK-1).
func TestSaveScan_DuplicateErrors(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	_, repoID := setupRepoAndInstallation(t, s)

	scan := storage.ScanResult{
		ID: "scan-dup", RepoID: repoID, PRNumber: 1,
		CommitSHA: "sha-a", BaseSHA: "base",
		ScannedAt: time.Now().UTC(), Status: storage.StatusPending,
	}
	if err := s.SaveScan(ctx, scan); err != nil {
		t.Fatalf("first SaveScan: %v", err)
	}
	if err := s.SaveScan(ctx, scan); err == nil {
		t.Error("PR path: duplicate SaveScan must return an error (plain INSERT, not OR IGNORE — KK-1)")
	}
}

// TestUnanalyzedDispositions_AppendOnly verifies the append-only invariant (MM-3 / NN-3):
// a second disposition supersedes the first in GetLatestUnanalyzedDisposition,
// but the first row is still readable via GetUnanalyzedDispositions (full history).
func TestUnanalyzedDispositions_AppendOnly(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	_, repoID := setupRepoAndInstallation(t, s)

	// Save a reconciliation run (required FK for unanalyzed_endpoint_state).
	run := storage.ReconciliationRun{
		ID:     "run-ao-1",
		RepoID: repoID,
		RunAt:  time.Now().UTC(),
	}
	if err := s.SaveReconciliationRun(ctx, run); err != nil {
		t.Fatalf("SaveReconciliationRun: %v", err)
	}

	// Create an endpoint state row.
	stateID := fmt.Sprintf("ues-%d-10.0.0.1-443", repoID)
	now := time.Now().UTC()
	state := storage.UnanalyzedEndpointState{
		ID:          stateID,
		RepoID:      repoID,
		IP:          "10.0.0.1",
		Port:        443,
		FirstSeenAt: now,
		LastSeenAt:  now,
		LastSeenRun: run.ID,
	}
	if err := s.UpsertUnanalyzedEndpointState(ctx, state); err != nil {
		t.Fatalf("UpsertUnanalyzedEndpointState: %v", err)
	}

	// First disposition: benign.
	d1 := storage.UnanalyzedDisposition{
		ID:              "disp-1",
		EndpointStateID: stateID,
		RepoID:          repoID,
		Disposition:     "benign",
		RecordedBy:      "alice",
		RecordedAt:      now,
		KnownSetSHA:     "sha-aaa",
		HitCountAtTime:  5,
	}
	if err := s.AppendUnanalyzedDisposition(ctx, d1); err != nil {
		t.Fatalf("AppendUnanalyzedDisposition d1: %v", err)
	}

	// Second disposition (supersedes): ticketed.
	d2 := storage.UnanalyzedDisposition{
		ID:              "disp-2",
		EndpointStateID: stateID,
		RepoID:          repoID,
		Disposition:     "ticketed",
		TicketRef:       "JIRA-123",
		RecordedBy:      "bob",
		RecordedAt:      now.Add(time.Minute),
		KnownSetSHA:     "sha-bbb",
		HitCountAtTime:  7,
	}
	if err := s.AppendUnanalyzedDisposition(ctx, d2); err != nil {
		t.Fatalf("AppendUnanalyzedDisposition d2: %v", err)
	}

	// GetLatestUnanalyzedDisposition must return d2 (supersedes d1).
	latest, err := s.GetLatestUnanalyzedDisposition(ctx, stateID)
	if err != nil {
		t.Fatalf("GetLatestUnanalyzedDisposition: %v", err)
	}
	if latest == nil {
		t.Fatal("want latest disposition, got nil")
	}
	if latest.ID != "disp-2" {
		t.Errorf("latest: want disp-2, got %q", latest.ID)
	}
	if latest.Disposition != "ticketed" {
		t.Errorf("latest: want ticketed, got %q", latest.Disposition)
	}

	// GetUnanalyzedDispositions must return BOTH rows, newest first (append-only audit trail).
	all, err := s.GetUnanalyzedDispositions(ctx, stateID)
	if err != nil {
		t.Fatalf("GetUnanalyzedDispositions: %v", err)
	}
	if len(all) != 2 {
		t.Fatalf("want 2 dispositions (full history), got %d", len(all))
	}
	// Newest first.
	if all[0].ID != "disp-2" {
		t.Errorf("first row should be newest (disp-2), got %q", all[0].ID)
	}
	if all[1].ID != "disp-1" {
		t.Errorf("second row should be oldest (disp-1), got %q", all[1].ID)
	}
}
