// Package ingest provides the adapter framework and join logic for ingesting
// external security scanner findings into the TASS capability graph.
package ingest

import "io"

// LocationHint is a file:line point extracted from a raw finding.
// Confidence indicates how trustworthy this hint is for the proximity join.
type LocationHint struct {
	File       string
	Line       int
	Confidence string // "high" | "medium" | "low"
	Symbol     string // optional — function/method name for cross-confirmation
}

// RawFinding is the adapter-agnostic representation of one external finding.
// Adapters normalize their format into this struct; the join operates on RawFinding.
type RawFinding struct {
	SourceID        string
	Title           string
	Severity        string // "HIGH" | "MEDIUM" | "LOW"
	Confidence      string // "low" | "medium" | "high"
	Category        string // normalized slug, e.g. "sql-injection"
	CWEID           string // "CWE-N" or ""
	Description     string
	ExploitScenario string
	Recommendation  string
	Snippet         string
	Symbol          string

	// LocationHints is ordered by join priority (highest confidence first).
	// Empty means the adapter could not extract any usable location → no_hint bucket.
	LocationHints []LocationHint
}

// FindingSource parses one external scanner's output format into RawFindings.
// Each adapter handles exactly one (source, format_version) pair.
type FindingSource interface {
	// Source returns the canonical source name, e.g. "claude-security".
	Source() string
	// Parse reads all findings from r.
	// Returns an error wrapping ErrUnrecognizedVersion on unknown format_version (PP-1).
	Parse(r io.Reader) ([]RawFinding, error)
}
