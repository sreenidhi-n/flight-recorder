package ingest

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"time"

	"github.com/tass-security/tass/internal/storage"
)

// IngestStore is the minimal storage interface required by Ingest.
// storage.Store is a superset of this interface.
type IngestStore interface {
	GetCapabilityLocations(ctx context.Context, repoID int64) ([]storage.CapabilityLocation, error)
	SaveIngestRun(ctx context.Context, run storage.IngestRun) error
	SaveExternalFindings(ctx context.Context, findings []storage.ExternalFinding) error
}

// Config controls ingest behavior.
type Config struct {
	// Proximity is the maximum |line_delta| for a proximity join (default DefaultProximity).
	Proximity int
	// RunBy is the actor performing the ingest (CLI user or "system").
	RunBy string
}

// Result summarizes one completed ingest run.
type Result struct {
	RunID          string
	MatchedCount   int
	UnmatchedCount int
	NoHintCount    int
}

// Ingest parses findings from src, joins them against the repo's capability locations,
// and persists the run + findings. stampSHA is the CLAUDE-SECURITY-REVISION-<sha> tag;
// pass "" when no stamp file is available (SourceFileSHA will be empty, idempotency guard skipped).
func Ingest(ctx context.Context, src FindingSource, r io.Reader, stampSHA string, repoID int64, store IngestStore, cfg Config) (*Result, error) {
	if cfg.Proximity <= 0 {
		cfg.Proximity = DefaultProximity
	}

	rawFindings, err := src.Parse(r)
	if err != nil {
		return nil, fmt.Errorf("ingest: parse: %w", err)
	}

	locs, err := store.GetCapabilityLocations(ctx, repoID)
	if err != nil {
		return nil, fmt.Errorf("ingest: load capability locations: %w", err)
	}

	runID := newID("ingest")
	now := time.Now().UTC()
	findings := make([]storage.ExternalFinding, 0, len(rawFindings))

	var matched, unmatched, noHint int
	for _, rf := range rawFindings {
		jr := JoinFinding(rf, locs, cfg.Proximity)
		switch jr.Bucket {
		case "matched":
			matched++
		case "unmatched":
			unmatched++
		case "no_hint":
			noHint++
		}
		findings = append(findings, storage.ExternalFinding{
			ID:               newID("ef"),
			RunID:            runID,
			RepoID:           repoID,
			Source:           src.Source(),
			SourceFileSHA:    stampSHA,
			FindingID:        rf.SourceID,
			Title:            rf.Title,
			File:             locationFile(rf),
			Line:             locationLine(rf),
			Severity:         rf.Severity,
			Confidence:       rf.Confidence,
			Category:         rf.Category,
			CWEID:            rf.CWEID,
			Description:      rf.Description,
			ExploitScenario:  rf.ExploitScenario,
			Recommendation:   rf.Recommendation,
			Snippet:          rf.Snippet,
			Symbol:           rf.Symbol,
			Bucket:           jr.Bucket,
			MatchedCapID:     jr.MatchedCapID,
			MatchConfidence:  jr.MatchConfidence,
			CategoryMismatch: jr.CategoryMismatch,
			IngestedAt:       now,
			IngestedBy:       cfg.RunBy,
		})
	}

	run := storage.IngestRun{
		ID:             runID,
		RepoID:         repoID,
		Source:         src.Source(),
		SourceFileSHA:  stampSHA,
		ParsedCount:    len(rawFindings),
		MatchedCount:   matched,
		UnmatchedCount: unmatched,
		NoHintCount:    noHint,
		RunBy:          cfg.RunBy,
		RunAt:          now,
	}
	if err := store.SaveIngestRun(ctx, run); err != nil {
		return nil, fmt.Errorf("ingest: save run: %w", err)
	}
	if err := store.SaveExternalFindings(ctx, findings); err != nil {
		return nil, fmt.Errorf("ingest: save findings: %w", err)
	}

	return &Result{
		RunID:          runID,
		MatchedCount:   matched,
		UnmatchedCount: unmatched,
		NoHintCount:    noHint,
	}, nil
}

func locationFile(rf RawFinding) string {
	if len(rf.LocationHints) > 0 {
		return rf.LocationHints[0].File
	}
	return ""
}

func locationLine(rf RawFinding) int {
	if len(rf.LocationHints) > 0 {
		return rf.LocationHints[0].Line
	}
	return 0
}

// newID generates a short unique ID with a prefix.
func newID(prefix string) string {
	h := sha256.New()
	_, _ = h.Write([]byte(fmt.Sprintf("%s-%d-%d", prefix, time.Now().UnixNano(), time.Now().UnixMicro())))
	return prefix + "-" + hex.EncodeToString(h.Sum(nil))[:12]
}
