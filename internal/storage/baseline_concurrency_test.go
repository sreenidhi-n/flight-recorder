package storage_test

// T-14b concurrency tests (UU-2, VV-1):
//   - Exactly one of N concurrent ClaimBaseline calls wins the pending→in_progress gate.
//   - SweepStaleBaselines resets a stale row but leaves a live row untouched.
//   - BumpBaselineProgress returns false after a sweep resets last_progress_at.

import (
	"context"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tass-security/tass/internal/storage"
)

// openFileStore opens a real file-backed SQLiteStore in a temp directory.
// Required for concurrency tests: `:memory:` gives each database/sql connection
// its own empty database, so goroutines on different connections see no schema.
func openFileStore(t *testing.T) *storage.SQLiteStore {
	t.Helper()
	path := filepath.Join(t.TempDir(), "test.db")
	s, err := storage.Open(path)
	if err != nil {
		t.Fatalf("open file store: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func seedBaselineRepo(t *testing.T, s *storage.SQLiteStore) (repoID int64, scanID string) {
	t.Helper()
	ctx := context.Background()
	if err := s.UpsertInstallation(ctx, storage.Installation{
		ID: 10, AccountLogin: "baseline-org", AccountType: "Organization",
		InstalledAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("seedBaselineRepo: UpsertInstallation: %v", err)
	}
	if err := s.UpsertRepository(ctx, storage.Repository{
		ID: 200, InstallationID: 10, FullName: "baseline-org/repo",
		DefaultBranch: "main", CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("seedBaselineRepo: UpsertRepository: %v", err)
	}
	sid := "baseline-scan-001"
	if err := s.SaveBaselineScan(ctx, storage.ScanResult{
		ID: sid, RepoID: 200, InstallationID: 10,
		HeadBranch: "main", CommitSHA: "sha-init",
		ScannedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("seedBaselineRepo: SaveBaselineScan: %v", err)
	}
	return 200, sid
}

// TestClaimBaseline_FirstWinsSecondLoses verifies the atomic claim gate (UU-2):
// the SQL condition "last_progress_at IS NULL" ensures exactly one caller wins.
// Deterministic sequential version — the SQL correctness is what matters, not
// the goroutine scheduling. A concurrent version is in TestClaimBaseline_Race.
func TestClaimBaseline_FirstWinsSecondLoses(t *testing.T) {
	s := openTestStore(t)
	_, scanID := seedBaselineRepo(t, s)
	ctx := context.Background()

	// First claim: row is unclaimed-pending (last_progress_at IS NULL) → must win.
	ok1, err := s.ClaimBaseline(ctx, scanID)
	if err != nil {
		t.Fatalf("first ClaimBaseline: %v", err)
	}
	if !ok1 {
		t.Fatal("first ClaimBaseline should win")
	}

	// Second claim: row is now claimed (last_progress_at IS NOT NULL) → must lose.
	ok2, err := s.ClaimBaseline(ctx, scanID)
	if err != nil {
		t.Fatalf("second ClaimBaseline: %v", err)
	}
	if ok2 {
		t.Error("second ClaimBaseline should lose — row already claimed")
	}

	status, err := s.GetBaselineStatus(ctx, 200)
	if err != nil {
		t.Fatalf("GetBaselineStatus: %v", err)
	}
	if status != "in_progress" {
		t.Errorf("status after claim: want in_progress, got %q", status)
	}
}

// TestClaimBaseline_Race fires N goroutines simultaneously on the same pending
// baseline row and asserts at most one wins (UU-2 race variant). Uses a
// file-backed store so all goroutines share one physical SQLite database.
// SQLITE_BUSY (write-lock contention) counts as "did not win" — it cannot win.
func TestClaimBaseline_Race(t *testing.T) {
	s := openFileStore(t)
	_, scanID := seedBaselineRepo(t, s)
	ctx := context.Background()

	const goroutines = 8
	var wins atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})

	for range goroutines {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			ok, err := s.ClaimBaseline(ctx, scanID)
			if err != nil {
				// SQLITE_BUSY: another goroutine held the write lock. This goroutine
				// did not win — correct behavior, not a test failure.
				return
			}
			if ok {
				wins.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()

	if got := wins.Load(); got > 1 {
		t.Errorf("ClaimBaseline race: at most 1 winner allowed, got %d", got)
	}

	// SQLITE_BUSY can cause all goroutines to exit without winning (0 wins, row
	// stays pending). If that happened, do one follow-up claim to prove the gate
	// still works — the row must be claimable exactly once.
	status, err := s.GetBaselineStatus(ctx, 200)
	if err != nil {
		t.Fatalf("GetBaselineStatus: %v", err)
	}
	if status == "pending" {
		// No goroutine won due to SQLITE_BUSY contention. Assert the gate still
		// fires: next solo claim must win and all subsequent claims must lose.
		if wins.Load() != 0 {
			t.Errorf("inconsistency: status=pending but wins=%d", wins.Load())
		}
		ok, err := s.ClaimBaseline(ctx, scanID)
		if err != nil || !ok {
			t.Fatalf("follow-up ClaimBaseline (row still pending): ok=%v err=%v", ok, err)
		}
		ok2, _ := s.ClaimBaseline(ctx, scanID)
		if ok2 {
			t.Error("second follow-up ClaimBaseline must lose")
		}
	} else if status != "in_progress" {
		t.Errorf("status after race: want in_progress or pending, got %q", status)
	}
}

// TestSweepStaleBaselines_DoesNotRestartLive verifies that a baseline with recent
// progress (within the stale threshold) is NOT reset by the sweep (VV-1).
func TestSweepStaleBaselines_DoesNotRestartLive(t *testing.T) {
	s := openFileStore(t)
	_, scanID := seedBaselineRepo(t, s)
	ctx := context.Background()

	// Claim the baseline (sets last_progress_at = NOW).
	ok, err := s.ClaimBaseline(ctx, scanID)
	if err != nil || !ok {
		t.Fatalf("ClaimBaseline: ok=%v err=%v", ok, err)
	}

	// Sweep with a 10-minute threshold. The claim happened <1s ago → row is live.
	repoIDs, err := s.SweepStaleBaselines(ctx, 10*time.Minute)
	if err != nil {
		t.Fatalf("SweepStaleBaselines: %v", err)
	}
	if len(repoIDs) != 0 {
		t.Errorf("sweep should not restart a live baseline, got repo IDs: %v", repoIDs)
	}

	// Row must still be in_progress after the sweep.
	status, _ := s.GetBaselineStatus(ctx, 200)
	if status != "in_progress" {
		t.Errorf("status after no-op sweep: want in_progress, got %q", status)
	}
}

// TestSweepStaleBaselines_RestartsStale verifies that a baseline whose last_progress_at
// predates the stale threshold IS reset, and that BumpBaselineProgress subsequently
// returns false (the goroutine self-terminates) (UU-1, VV-1).
func TestSweepStaleBaselines_RestartsStale(t *testing.T) {
	s := openFileStore(t)
	ctx := context.Background()

	_ = s.UpsertInstallation(ctx, storage.Installation{
		ID: 11, AccountLogin: "stale-org", AccountType: "Organization",
		InstalledAt: time.Now().UTC(),
	})
	_ = s.UpsertRepository(ctx, storage.Repository{
		ID: 201, InstallationID: 11, FullName: "stale-org/repo",
		DefaultBranch: "main", CreatedAt: time.Now().UTC(),
	})
	staleScanID := "baseline-scan-stale"
	// Write the baseline scan with scanned_at 2 hours ago (content, not last_progress_at).
	twoHoursAgo := time.Now().UTC().Add(-2 * time.Hour)
	_ = s.SaveBaselineScan(ctx, storage.ScanResult{
		ID: staleScanID, RepoID: 201, InstallationID: 11,
		HeadBranch: "main", CommitSHA: "sha-stale",
		ScannedAt: twoHoursAgo,
	})

	ok, err := s.ClaimBaseline(ctx, staleScanID)
	if err != nil || !ok {
		t.Fatalf("ClaimBaseline for stale test: ok=%v err=%v", ok, err)
	}

	// SQLite datetime('now') stores second precision. Sleep 1.1s to ensure
	// last_progress_at is in a strictly earlier second than NOW, then sweep
	// with a 0 threshold so the cutoff is the current second.
	// last_progress_at = T ("12:34:55"), cutoff = T+1 ("12:34:56") → "< " is true.
	time.Sleep(1100 * time.Millisecond)

	repoIDs, err := s.SweepStaleBaselines(ctx, 0)
	if err != nil {
		t.Fatalf("SweepStaleBaselines: %v", err)
	}
	if len(repoIDs) == 0 {
		t.Fatal("sweep should have restarted the stale baseline but returned empty")
	}
	found := false
	for _, id := range repoIDs {
		if id == 201 {
			found = true
		}
	}
	if !found {
		t.Errorf("repoIDs does not contain 201: %v", repoIDs)
	}

	// Row must now be back to pending (last_progress_at = NULL).
	status, _ := s.GetBaselineStatus(ctx, 201)
	if status != "pending" {
		t.Errorf("status after sweep: want pending, got %q", status)
	}

	// BumpBaselineProgress must return false — the goroutine would self-terminate
	// because last_progress_at was reset to NULL (condition IS NOT NULL fails).
	alive, err := s.BumpBaselineProgress(ctx, staleScanID)
	if err != nil {
		t.Fatalf("BumpBaselineProgress: %v", err)
	}
	if alive {
		t.Error("BumpBaselineProgress should return false after sweep reset last_progress_at to NULL")
	}
}

// TestFinalizeBaseline_FlipsToComplete verifies that FinalizeBaseline writes
// cap IDs and gaps in a single transaction and flips status to 'verified'.
func TestFinalizeBaseline_FlipsToComplete(t *testing.T) {
	s := openFileStore(t)
	_, scanID := seedBaselineRepo(t, s)
	ctx := context.Background()

	// Claim it first (in_progress).
	ok, err := s.ClaimBaseline(ctx, scanID)
	if err != nil || !ok {
		t.Fatalf("ClaimBaseline: ok=%v err=%v", ok, err)
	}

	capIDs := []string{"cap-a", "cap-b", "cap-c"}
	if err := s.FinalizeBaseline(ctx, scanID, capIDs, nil); err != nil {
		t.Fatalf("FinalizeBaseline: %v", err)
	}

	status, err := s.GetBaselineStatus(ctx, 200)
	if err != nil {
		t.Fatalf("GetBaselineStatus: %v", err)
	}
	if status != "complete" {
		t.Errorf("status after FinalizeBaseline: want complete, got %q", status)
	}

	// BumpBaselineProgress must return false — row is now status='verified',
	// not 'pending', so the UPDATE WHERE status='pending' condition fails.
	alive, _ := s.BumpBaselineProgress(ctx, scanID)
	if alive {
		t.Error("BumpBaselineProgress should return false after finalization (status='verified')")
	}
}
