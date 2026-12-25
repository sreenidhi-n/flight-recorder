package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/tass-security/tass/internal/ingest"
	"github.com/tass-security/tass/internal/ingest/claudesecurity"
	"github.com/tass-security/tass/internal/storage"
	"github.com/tass-security/tass/pkg/errs"
)

func runIngest(args []string) (int, error) {
	if len(args) == 0 {
		fmt.Fprintf(os.Stderr, "usage: tass ingest <source> [flags]\n\nSources:\n  claude-security   Ingest CLAUDE-SECURITY-RESULTS.jsonl\n")
		return 1, nil
	}
	source := args[0]
	switch source {
	case "claude-security":
		return runIngestClaudeSecurity(args[1:])
	default:
		return 1, fmt.Errorf("unknown ingest source %q — supported: claude-security", source)
	}
}

func runIngestClaudeSecurity(args []string) (int, error) {
	fs := flag.NewFlagSet("ingest claude-security", flag.ContinueOnError)
	dbPath := fs.String("db", "tass.db", "path to TASS SQLite database")
	repoName := fs.String("repo", "", "repository full name (owner/repo) — required")
	inputPath := fs.String("input", "", "path to CLAUDE-SECURITY-RESULTS.jsonl — required")
	stampPath := fs.String("stamp", "", "path to CLAUDE-SECURITY-REVISION-*.json (optional; enables idempotency guard)")
	proximity := fs.Int("proximity", ingest.DefaultProximity, "maximum line delta for proximity join")
	runBy := fs.String("run-by", "", "actor performing the ingest (defaults to $USER)")

	if err := fs.Parse(args); err != nil {
		return 1, err
	}
	if *repoName == "" {
		return 1, fmt.Errorf("--repo is required")
	}
	if *inputPath == "" {
		return 1, fmt.Errorf("--input is required")
	}
	if *runBy == "" {
		*runBy = os.Getenv("USER")
		if *runBy == "" {
			*runBy = "system"
		}
	}

	store, err := storage.Open(*dbPath)
	if err != nil {
		return 1, fmt.Errorf("open db: %w", err)
	}
	defer store.Close()

	repo, err := store.FindRepoByName(context.Background(), *repoName)
	if err != nil {
		return 1, fmt.Errorf("repo %q not found in database: %w", *repoName, err)
	}

	f, err := os.Open(*inputPath)
	if err != nil {
		return 1, fmt.Errorf("open input: %w", err)
	}
	defer f.Close()

	// Extract source_file_sha from the stamp filename if provided.
	stampSHA := ""
	if *stampPath != "" {
		stampSHA = extractRevisionTag(*stampPath)
	}

	src := claudesecurity.New()
	result, err := ingest.Ingest(context.Background(), src, f, stampSHA, repo.ID, store, ingest.Config{
		Proximity: *proximity,
		RunBy:     *runBy,
	})
	if err != nil {
		if errors.Is(err, errs.ErrDuplicateIngestSHA) {
			fmt.Fprintf(os.Stderr, "tass ingest: already ingested scan %q for repo %q — skipping (D-2)\n", stampSHA, *repoName)
			return 0, nil
		}
		if errors.Is(err, claudesecurity.ErrUnrecognizedVersion) {
			// PP-1: hard error, not degraded parse. Never "0 matched / all unmatched = clean".
			fmt.Fprintf(os.Stderr, "tass ingest: %v\n", err)
			return 1, nil
		}
		return 1, err
	}

	fmt.Printf("tass ingest claude-security: run %s\n", result.RunID)
	fmt.Printf("  matched:   %d\n", result.MatchedCount)
	fmt.Printf("  unmatched: %d\n", result.UnmatchedCount)
	fmt.Printf("  no_hint:   %d\n", result.NoHintCount)
	if result.UnmatchedCount > 0 {
		fmt.Printf("  WARNING: %d finding(s) had no matching TASS capability — real security gaps without governance records\n", result.UnmatchedCount)
	}
	return 0, nil
}

// extractRevisionTag extracts the 12-char hex (and optional "-dirty") portion
// from a CLAUDE-SECURITY-REVISION-<sha>.json filename.
// Returns "" if the filename does not match the expected pattern.
func extractRevisionTag(path string) string {
	// Strip directory prefix and .json suffix.
	name := path
	if idx := strings.LastIndexByte(name, '/'); idx >= 0 {
		name = name[idx+1:]
	}
	if idx := strings.LastIndexByte(name, '\\'); idx >= 0 {
		name = name[idx+1:]
	}
	const prefix = "CLAUDE-SECURITY-REVISION-"
	const suffix = ".json"
	if !strings.HasPrefix(name, prefix) || !strings.HasSuffix(name, suffix) {
		return ""
	}
	return strings.TrimSuffix(strings.TrimPrefix(name, prefix), suffix)
}
