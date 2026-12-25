package ingest_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/tass-security/tass/internal/ingest"
	"github.com/tass-security/tass/internal/ingest/claudesecurity"
	"github.com/tass-security/tass/internal/storage"
	"github.com/tass-security/tass/pkg/errs"
)

// --- Test 1: matched bucket (exact join) ---

func TestIngest_Matched_ExactJoin(t *testing.T) {
	// TASS knows about a SQL capability at internal/db/query.go:42.
	locs := []storage.CapabilityLocation{
		{CapID: "ast:go:database/sql:Query", Category: "database_operation", File: "internal/db/query.go", Line: 42},
	}
	store := newIngestMemStore(locs)

	jsonl := `{"id":"F1","title":"SQL Injection","file":"internal/db/query.go","line":42,"description":"d","exploit_scenario":"e","category":"sql-injection","severity":"HIGH","confidence":"high"}`
	src := claudesecurity.New()
	result, err := ingest.Ingest(context.Background(), src, strings.NewReader(jsonl), "", 1, store, ingest.Config{})
	if err != nil {
		t.Fatalf("Ingest: %v", err)
	}
	if result.MatchedCount != 1 {
		t.Errorf("want 1 matched, got %d", result.MatchedCount)
	}
	if result.UnmatchedCount != 0 {
		t.Errorf("want 0 unmatched, got %d", result.UnmatchedCount)
	}
	if result.NoHintCount != 0 {
		t.Errorf("want 0 no_hint, got %d", result.NoHintCount)
	}
	if len(store.findings) != 1 || store.findings[0].Bucket != "matched" {
		t.Errorf("finding bucket: want matched, got %q", store.findings[0].Bucket)
	}
	if store.findings[0].MatchConfidence != "exact" {
		t.Errorf("match_confidence: want exact, got %q", store.findings[0].MatchConfidence)
	}
}

// --- Test 2: unmatched bucket (location found, no cap at that location) ---

func TestIngest_Unmatched_LocationButNoCapMatch(t *testing.T) {
	// TASS capability is in a DIFFERENT file — no match.
	locs := []storage.CapabilityLocation{
		{CapID: "ast:go:database/sql:Query", Category: "database_operation", File: "internal/other/file.go", Line: 10},
	}
	store := newIngestMemStore(locs)

	jsonl := `{"id":"F1","title":"SQL Injection","file":"internal/db/query.go","line":42,"description":"d","exploit_scenario":"e","category":"sql-injection","severity":"HIGH","confidence":"high"}`
	src := claudesecurity.New()
	result, err := ingest.Ingest(context.Background(), src, strings.NewReader(jsonl), "", 1, store, ingest.Config{})
	if err != nil {
		t.Fatalf("Ingest: %v", err)
	}
	// PP-2: unmatched is a real gap — must never be zero when a finding had a location.
	if result.UnmatchedCount != 1 {
		t.Errorf("want 1 unmatched, got %d", result.UnmatchedCount)
	}
	if result.NoHintCount != 0 {
		t.Errorf("want 0 no_hint — a finding with a location is NOT no_hint, got %d", result.NoHintCount)
	}
	if store.findings[0].Bucket != "unmatched" {
		t.Errorf("bucket: want unmatched, got %q", store.findings[0].Bucket)
	}
}

// --- Test 3: no_hint bucket (no usable file in the finding) ---

// PP-2: no_hint must never inflate the unmatched count.
func TestIngest_NoHint_EmptyFile_NeverInflatesUnmatched(t *testing.T) {
	locs := []storage.CapabilityLocation{
		{CapID: "ast:go:database/sql:Query", Category: "database_operation", File: "internal/db/query.go", Line: 42},
	}
	store := newIngestMemStore(locs)

	// Finding with no file field → no LocationHints → no_hint bucket.
	jsonl := `{"id":"F1","title":"Hardcoded Secret","file":"","line":0,"description":"d","exploit_scenario":"e","category":"hardcoded-secret","severity":"LOW","confidence":"low"}`
	src := claudesecurity.New()
	result, err := ingest.Ingest(context.Background(), src, strings.NewReader(jsonl), "", 1, store, ingest.Config{})
	if err != nil {
		t.Fatalf("Ingest: %v", err)
	}
	if result.NoHintCount != 1 {
		t.Errorf("want 1 no_hint, got %d", result.NoHintCount)
	}
	if result.UnmatchedCount != 0 {
		t.Errorf("no_hint must NOT inflate unmatched: want 0, got %d", result.UnmatchedCount)
	}
	if store.findings[0].Bucket != "no_hint" {
		t.Errorf("bucket: want no_hint, got %q", store.findings[0].Bucket)
	}
}

// --- Test 4: PP-1 — unrecognized format_version aborts ingest, returns error ---

// A version error must abort immediately. The alternative — 0 matched / all unmatched —
// reads as "no security gaps," which is the worst false-clean for a security integration.
func TestIngest_UnrecognizedVersion_Aborts(t *testing.T) {
	store := newIngestMemStore(nil)
	jsonl := `{"id":"F1","title":"XSS","file":"src/app.js","line":10,"description":"d","exploit_scenario":"e","category":"xss","severity":"HIGH","confidence":"high","format_version":"99"}`
	src := claudesecurity.New()
	_, err := ingest.Ingest(context.Background(), src, strings.NewReader(jsonl), "", 1, store, ingest.Config{})
	if err == nil {
		t.Fatal("expected error for unrecognized format_version, got nil")
	}
	if !errors.Is(err, claudesecurity.ErrUnrecognizedVersion) {
		t.Errorf("want ErrUnrecognizedVersion in error chain, got: %v", err)
	}
	// No run should be persisted when the parse fails.
	if store.run != nil {
		t.Error("ingest run must not be saved when parse aborts (PP-1)")
	}
}

// --- Test 5: proximity join (line delta within tolerance) ---

func TestIngest_Matched_ProximityJoin(t *testing.T) {
	// Cap is at line 40, finding is at line 43 — delta 3, within default tolerance of 5.
	locs := []storage.CapabilityLocation{
		{CapID: "ast:go:database/sql:Exec", Category: "database_operation", File: "internal/db/write.go", Line: 40},
	}
	store := newIngestMemStore(locs)

	jsonl := `{"id":"F1","title":"SQL Injection","file":"internal/db/write.go","line":43,"description":"d","exploit_scenario":"e","category":"sql-injection","severity":"HIGH","confidence":"high"}`
	src := claudesecurity.New()
	result, err := ingest.Ingest(context.Background(), src, strings.NewReader(jsonl), "", 1, store, ingest.Config{Proximity: 5})
	if err != nil {
		t.Fatalf("Ingest: %v", err)
	}
	if result.MatchedCount != 1 {
		t.Errorf("want 1 matched (proximity), got %d", result.MatchedCount)
	}
	if store.findings[0].MatchConfidence != "proximity" {
		t.Errorf("match_confidence: want proximity, got %q", store.findings[0].MatchConfidence)
	}
}

// --- Test 3b: PP-2 combined-counts — no_hint and unmatched in the same run (PP-2 / Check 3) ---

// Two findings in one run: one with no file (no_hint) and one with a location but no cap match
// (unmatched). Asserts that counts are separate and no_hint never inflates unmatched.
func TestIngest_PP2_NoHintAndUnmatched_CountedSeparately(t *testing.T) {
	// Cap exists at a different file — no match for the "has-location" finding.
	locs := []storage.CapabilityLocation{
		{CapID: "ast:go:database/sql:Query", Category: "database_operation", File: "internal/db/other.go", Line: 10},
	}
	store := newIngestMemStore(locs)

	// Two findings:
	// F1: has a file location but no cap at that location → unmatched
	// F2: no file → no_hint
	jsonl := `{"id":"F1","title":"SQL Injection","file":"internal/db/query.go","line":42,"description":"d","exploit_scenario":"e","category":"sql-injection","severity":"HIGH","confidence":"high"}
{"id":"F2","title":"Hardcoded Secret","file":"","line":0,"description":"d","exploit_scenario":"e","category":"hardcoded-secret","severity":"LOW","confidence":"low"}`

	src := claudesecurity.New()
	result, err := ingest.Ingest(context.Background(), src, strings.NewReader(jsonl), "", 1, store, ingest.Config{})
	if err != nil {
		t.Fatalf("Ingest: %v", err)
	}

	// PP-2: each bucket must be counted independently.
	if result.UnmatchedCount != 1 {
		t.Errorf("unmatched: want 1, got %d", result.UnmatchedCount)
	}
	if result.NoHintCount != 1 {
		t.Errorf("no_hint: want 1, got %d", result.NoHintCount)
	}
	if result.MatchedCount != 0 {
		t.Errorf("matched: want 0, got %d", result.MatchedCount)
	}
	// Verify individual finding buckets.
	buckets := map[string]string{}
	for _, f := range store.findings {
		buckets[f.FindingID] = f.Bucket
	}
	if buckets["F1"] != "unmatched" {
		t.Errorf("F1 bucket: want unmatched, got %q", buckets["F1"])
	}
	if buckets["F2"] != "no_hint" {
		t.Errorf("F2 bucket: want no_hint, got %q", buckets["F2"])
	}
}

// --- Test 4b: join tie-break — nearest wins, true tie abstains (Check 4 / D-19 / OO-2) ---

// A finding at line 14 with caps at line 12 (delta=2) and line 17 (delta=3): nearest (line 12) wins.
func TestJoin_ProximityTieBreak_NearestWins(t *testing.T) {
	locs := []storage.CapabilityLocation{
		{CapID: "cap-far", Category: "database_operation", File: "db/query.go", Line: 17},  // delta=3 — farther
		{CapID: "cap-near", Category: "database_operation", File: "db/query.go", Line: 12}, // delta=2 — nearest
	}
	store := newIngestMemStore(locs)

	jsonl := `{"id":"F1","title":"SQL Injection","file":"db/query.go","line":14,"description":"d","exploit_scenario":"e","category":"sql-injection","severity":"HIGH","confidence":"high"}`
	src := claudesecurity.New()
	result, err := ingest.Ingest(context.Background(), src, strings.NewReader(jsonl), "", 1, store, ingest.Config{Proximity: 5})
	if err != nil {
		t.Fatalf("Ingest: %v", err)
	}
	if result.MatchedCount != 1 {
		t.Fatalf("want 1 matched, got %d", result.MatchedCount)
	}
	if store.findings[0].MatchedCapID != "cap-near" {
		t.Errorf("tie-break: want cap-near (delta=2), got %q (delta may be larger)", store.findings[0].MatchedCapID)
	}
}

// A finding at line 14 with caps at line 12 AND line 16 — both delta=2, true tie.
// Must abstain (unmatched) rather than mis-attribute to the wrong capability (D-19 / OO-2).
func TestJoin_ProximityTrueTie_Abstains(t *testing.T) {
	locs := []storage.CapabilityLocation{
		{CapID: "cap-a", Category: "database_operation", File: "db/query.go", Line: 12}, // delta=2
		{CapID: "cap-b", Category: "database_operation", File: "db/query.go", Line: 16}, // delta=2
	}
	store := newIngestMemStore(locs)

	jsonl := `{"id":"F1","title":"SQL Injection","file":"db/query.go","line":14,"description":"d","exploit_scenario":"e","category":"sql-injection","severity":"HIGH","confidence":"high"}`
	src := claudesecurity.New()
	result, err := ingest.Ingest(context.Background(), src, strings.NewReader(jsonl), "", 1, store, ingest.Config{Proximity: 5})
	if err != nil {
		t.Fatalf("Ingest: %v", err)
	}
	// True tie: abstain rather than mis-attribute (D-19 / OO-2).
	// unmatched is the correct bucket — the finding is real but attribution is ambiguous.
	if result.UnmatchedCount != 1 {
		t.Errorf("true-tie must abstain (unmatched), got matched=%d unmatched=%d no_hint=%d",
			result.MatchedCount, result.UnmatchedCount, result.NoHintCount)
	}
	if result.MatchedCount != 0 {
		t.Errorf("true-tie must never produce a match: got matched=%d cap=%q",
			result.MatchedCount, store.findings[0].MatchedCapID)
	}
}

// --- Test 6: duplicate SHA is idempotent (D-2) ---

func TestIngest_DuplicateSHA_IsIdempotent(t *testing.T) {
	store := newIngestMemStore(nil)
	store.duplicateSHA = true // simulate UNIQUE constraint failure

	jsonl := `{"id":"F1","title":"XSS","file":"src/app.js","line":10,"description":"d","exploit_scenario":"e","category":"xss","severity":"HIGH","confidence":"high"}`
	src := claudesecurity.New()
	_, err := ingest.Ingest(context.Background(), src, strings.NewReader(jsonl), "abc123", 1, store, ingest.Config{})
	if err == nil {
		t.Fatal("expected ErrDuplicateIngestSHA")
	}
	if !errors.Is(err, errs.ErrDuplicateIngestSHA) {
		t.Errorf("want ErrDuplicateIngestSHA, got: %v", err)
	}
}

// --- helpers ---

// ingestMemStore implements only the ingest.IngestStore subset.
type ingestMemStore struct {
	locs         []storage.CapabilityLocation
	run          *storage.IngestRun
	findings     []storage.ExternalFinding
	duplicateSHA bool
}

func newIngestMemStore(locs []storage.CapabilityLocation) *ingestMemStore {
	return &ingestMemStore{locs: locs}
}

func (s *ingestMemStore) GetCapabilityLocations(_ context.Context, _ int64) ([]storage.CapabilityLocation, error) {
	return s.locs, nil
}

func (s *ingestMemStore) SaveIngestRun(_ context.Context, run storage.IngestRun) error {
	if s.duplicateSHA {
		return fmt.Errorf("storage: SaveIngestRun: %w", errs.ErrDuplicateIngestSHA)
	}
	cp := run
	s.run = &cp
	return nil
}

func (s *ingestMemStore) SaveExternalFindings(_ context.Context, findings []storage.ExternalFinding) error {
	s.findings = append(s.findings, findings...)
	return nil
}

func (s *ingestMemStore) GetExternalFindings(_ context.Context, _ string) ([]storage.ExternalFinding, error) {
	return s.findings, nil
}
