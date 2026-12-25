// Package claudesecurity provides the tass ingest adapter for CLAUDE-SECURITY-RESULTS.jsonl.
// Schema source: github.com/anthropics/claude-plugins-official/plugins/claude-security/scripts/render_report.py
// REPORT_FIELDS and field semantics are stable across releases (declared in source header).
package claudesecurity

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/tass-security/tass/internal/ingest"
)

// ErrUnrecognizedVersion is returned by Parse when the JSONL contains an
// explicit format_version that this adapter does not recognize (PP-1).
// An absent format_version is treated as v1 for backward compatibility with
// scans produced before versioning was introduced.
var ErrUnrecognizedVersion = errors.New("unrecognized claude-security format_version")

// supportedVersion is the only format_version this adapter accepts when explicitly set.
const supportedVersion = "1"

// Adapter implements ingest.FindingSource for CLAUDE-SECURITY-RESULTS.jsonl.
type Adapter struct{}

// New returns a new Adapter.
func New() *Adapter { return &Adapter{} }

func (a *Adapter) Source() string { return "claude-security" }

// jsonlFinding mirrors the stable REPORT_FIELDS order from render_report.py.
type jsonlFinding struct {
	ID              string   `json:"id"`
	Title           string   `json:"title"`
	Impact          string   `json:"impact"`
	File            string   `json:"file"`
	Line            int      `json:"line"`
	Description     string   `json:"description"`
	ExploitScenario string   `json:"exploit_scenario"`
	Preconditions   []string `json:"preconditions"`
	Category        string   `json:"category"`
	Severity        string   `json:"severity"`
	Confidence      string   `json:"confidence"`
	Recommendation  string   `json:"recommendation"`
	CWEID           string   `json:"cwe_id"`
	Snippet         string   `json:"snippet"`
	Symbol          string   `json:"symbol"`
	// FormatVersion is optional — absent means v1 (backward compat).
	// Present and unrecognized → PP-1 hard error.
	FormatVersion string `json:"format_version,omitempty"`
}

// Parse reads one JSON object per line from r, returning all findings.
// PP-1: if any line contains an explicit unrecognized format_version, Parse
// aborts immediately and returns ErrUnrecognizedVersion — no partial results.
// This prevents a "0 matched / all unmatched" false-clean from a mis-parsed v2+ file.
func (a *Adapter) Parse(r io.Reader) ([]ingest.RawFinding, error) {
	var findings []ingest.RawFinding
	scanner := bufio.NewScanner(r)
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var raw jsonlFinding
		if err := json.Unmarshal([]byte(line), &raw); err != nil {
			return nil, fmt.Errorf("claude-security adapter: line %d: invalid JSON: %w", lineNum, err)
		}
		// PP-1: unrecognized explicit version → hard abort, no degraded parse.
		if raw.FormatVersion != "" && raw.FormatVersion != supportedVersion {
			return nil, fmt.Errorf(
				"claude-security adapter: line %d: %w %q — TASS needs an adapter update to parse this version",
				lineNum, ErrUnrecognizedVersion, raw.FormatVersion,
			)
		}
		findings = append(findings, toRawFinding(raw))
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("claude-security adapter: reading input: %w", err)
	}
	return findings, nil
}

// toRawFinding converts one parsed JSONL line to an adapter-agnostic RawFinding.
// Location extraction: file+line from the finding are the primary (and only) hint.
// An empty file field → no location hint → no_hint bucket (PP-2).
func toRawFinding(raw jsonlFinding) ingest.RawFinding {
	rf := ingest.RawFinding{
		SourceID:        raw.ID,
		Title:           raw.Title,
		Severity:        raw.Severity,
		Confidence:      raw.Confidence,
		Category:        raw.Category,
		CWEID:           raw.CWEID,
		Description:     raw.Description,
		ExploitScenario: raw.ExploitScenario,
		Recommendation:  raw.Recommendation,
		Snippet:         raw.Snippet,
		Symbol:          raw.Symbol,
	}
	if raw.File != "" {
		// Normalize: clean the path (removes ./, ../ redundancy) and use forward slashes.
		normalized := filepath.ToSlash(filepath.Clean(raw.File))
		// Trim a leading "./" that filepath.Clean may leave on relative paths.
		normalized = strings.TrimPrefix(normalized, "./")
		rf.LocationHints = []ingest.LocationHint{
			{
				File:       normalized,
				Line:       raw.Line,
				Confidence: "high", // render_report.py validates file as required field
				Symbol:     raw.Symbol,
			},
		}
	}
	return rf
}
