package storage_test

import (
	"context"
	"testing"
	"time"

	"github.com/tass-security/tass/internal/storage"
	"github.com/tass-security/tass/pkg/contracts"
)

// seedCRSFixtures inserts a minimal installation + repository, returning the repo ID.
func seedCRSFixtures(t *testing.T, s *storage.SQLiteStore) int64 {
	t.Helper()
	ctx := context.Background()
	if err := s.UpsertInstallation(ctx, storage.Installation{
		ID: 500, AccountLogin: "crs-org", AccountType: "Organization",
		InstalledAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("upsert installation: %v", err)
	}
	repo := storage.Repository{
		ID:            501,
		InstallationID: 500,
		FullName:      "crs-org/crs-repo",
		DefaultBranch: "main",
		CreatedAt:     time.Now().UTC(),
	}
	if err := s.UpsertRepository(ctx, repo); err != nil {
		t.Fatalf("upsert repository: %v", err)
	}
	return repo.ID
}

// TestPopulateCRS_BackfillRow_LastSeenSourceFlips verifies that when a
// backfill-sourced row exists, calling PopulateCRS with source='scan' leaves
// the `source` (first-seen source) unchanged but flips `last_seen_source` to 'scan'.
func TestPopulateCRS_BackfillRow_LastSeenSourceFlips(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	repoID := seedCRSFixtures(t, s)

	capID := "dep:go:github.com/foo/bar"
	cap := contracts.Capability{
		ID:       capID,
		Name:     "foo",
		Category: contracts.CatExternalDep,
		Source:   contracts.LayerDependency,
	}

	// Insert a backfill row via PopulateCRS with source='backfill'.
	if err := s.PopulateCRS(ctx, repoID, "sha-backfill", []contracts.Capability{cap}, "backfill"); err != nil {
		t.Fatalf("PopulateCRS backfill: %v", err)
	}

	// Confirm the row was inserted with source='backfill'.
	rows, err := s.GetCRSByCaps(ctx, repoID, []string{capID})
	if err != nil {
		t.Fatalf("GetCRSByCaps (after backfill): %v", err)
	}
	row, ok := rows[capID]
	if !ok {
		t.Fatalf("cap %q not found after backfill insert", capID)
	}
	if row.Source != "backfill" {
		t.Errorf("source after backfill: got %q, want %q", row.Source, "backfill")
	}
	if row.LastSeenSource != "backfill" {
		t.Errorf("last_seen_source after backfill: got %q, want %q", row.LastSeenSource, "backfill")
	}

	// Call PopulateCRS with source='scan' — simulates a real pipeline run.
	if err := s.PopulateCRS(ctx, repoID, "sha-scan", []contracts.Capability{cap}, "scan"); err != nil {
		t.Fatalf("PopulateCRS scan: %v", err)
	}

	// Verify: source (first-seen source) stays 'backfill', last_seen_source flips to 'scan'.
	rows, err = s.GetCRSByCaps(ctx, repoID, []string{capID})
	if err != nil {
		t.Fatalf("GetCRSByCaps (after scan): %v", err)
	}
	row, ok = rows[capID]
	if !ok {
		t.Fatalf("cap %q not found after scan update", capID)
	}
	if row.Source != "backfill" {
		t.Errorf("source must remain 'backfill' after scan update, got %q", row.Source)
	}
	if row.LastSeenSource != "scan" {
		t.Errorf("last_seen_source should flip to 'scan', got %q", row.LastSeenSource)
	}
	if row.LastSeenSHA != "sha-scan" {
		t.Errorf("last_seen_sha should update to 'sha-scan', got %q", row.LastSeenSHA)
	}
}

// TestGetCRSByCaps_ReturnsRows verifies that GetCRSByCaps returns exactly the
// rows matching the requested cap IDs, and not others.
func TestGetCRSByCaps_ReturnsRows(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	repoID := seedCRSFixtures(t, s)

	caps := []contracts.Capability{
		{ID: "cap-alpha", Name: "alpha", Category: contracts.CatNetworkAccess, Source: contracts.LayerAST},
		{ID: "cap-beta", Name: "beta", Category: contracts.CatFileSystem, Source: contracts.LayerAST},
		{ID: "cap-gamma", Name: "gamma", Category: contracts.CatDatabaseOp, Source: contracts.LayerAST},
	}
	if err := s.PopulateCRS(ctx, repoID, "sha-abc", caps, "scan"); err != nil {
		t.Fatalf("PopulateCRS: %v", err)
	}

	// Request only two of the three cap IDs.
	got, err := s.GetCRSByCaps(ctx, repoID, []string{"cap-alpha", "cap-beta"})
	if err != nil {
		t.Fatalf("GetCRSByCaps: %v", err)
	}
	if len(got) != 2 {
		t.Errorf("expected 2 rows, got %d", len(got))
	}
	for _, id := range []string{"cap-alpha", "cap-beta"} {
		row, ok := got[id]
		if !ok {
			t.Errorf("missing row for cap %q", id)
			continue
		}
		if row.RepoID != repoID {
			t.Errorf("row %q: RepoID got %d, want %d", id, row.RepoID, repoID)
		}
		if row.LastSeenSHA != "sha-abc" {
			t.Errorf("row %q: LastSeenSHA got %q, want %q", id, row.LastSeenSHA, "sha-abc")
		}
		if row.Source != "scan" {
			t.Errorf("row %q: Source got %q, want %q", id, row.Source, "scan")
		}
		if row.FirstSeenAt.IsZero() {
			t.Errorf("row %q: FirstSeenAt is zero", id)
		}
	}

	// cap-gamma should NOT appear in the result.
	if _, ok := got["cap-gamma"]; ok {
		t.Errorf("cap-gamma should not appear in a query for [alpha, beta]")
	}

	// Empty cap ID list should return empty map (not error).
	empty, err := s.GetCRSByCaps(ctx, repoID, nil)
	if err != nil {
		t.Fatalf("GetCRSByCaps(nil): %v", err)
	}
	if len(empty) != 0 {
		t.Errorf("expected empty map for nil cap IDs, got %d entries", len(empty))
	}

	// Query for a cap that doesn't exist should return empty (not error).
	missing, err := s.GetCRSByCaps(ctx, repoID, []string{"cap-nonexistent"})
	if err != nil {
		t.Fatalf("GetCRSByCaps(nonexistent): %v", err)
	}
	if len(missing) != 0 {
		t.Errorf("expected empty map for nonexistent cap, got %d entries", len(missing))
	}
}

// TestPopulateCRS_FirstSeenNotOverwritten verifies that the first_seen_at
// timestamp is never overwritten by subsequent scans.
func TestPopulateCRS_FirstSeenNotOverwritten(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	repoID := seedCRSFixtures(t, s)

	capID := "dep:go:example.com/lib"
	cap := contracts.Capability{ID: capID, Name: "lib", Category: contracts.CatExternalDep, Source: contracts.LayerDependency}

	// First insertion.
	if err := s.PopulateCRS(ctx, repoID, "sha-1", []contracts.Capability{cap}, "scan"); err != nil {
		t.Fatalf("PopulateCRS first: %v", err)
	}

	rows, err := s.GetCRSByCaps(ctx, repoID, []string{capID})
	if err != nil {
		t.Fatalf("GetCRSByCaps first: %v", err)
	}
	firstSeenAt := rows[capID].FirstSeenAt

	// Brief pause so clock can advance, then re-insert (simulate second scan).
	time.Sleep(10 * time.Millisecond)

	if err := s.PopulateCRS(ctx, repoID, "sha-2", []contracts.Capability{cap}, "scan"); err != nil {
		t.Fatalf("PopulateCRS second: %v", err)
	}

	rows, err = s.GetCRSByCaps(ctx, repoID, []string{capID})
	if err != nil {
		t.Fatalf("GetCRSByCaps second: %v", err)
	}
	if !rows[capID].FirstSeenAt.Equal(firstSeenAt) {
		t.Errorf("first_seen_at changed: was %v, now %v", firstSeenAt, rows[capID].FirstSeenAt)
	}
	if rows[capID].LastSeenSHA != "sha-2" {
		t.Errorf("last_seen_sha should update to sha-2, got %q", rows[capID].LastSeenSHA)
	}
}
