package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"time"

	"github.com/tass-security/tass/internal/storage"
	"github.com/tass-security/tass/pkg/contracts"
	"gopkg.in/yaml.v3"
)

// cbomSpecVersion is the Capability Manifest Spec version this build implements.
const cbomSpecVersion = "0.1"

// revertedNotObservedNote is the FF-3 / OQ-13 caveat for a reverted cap that has
// not been re-observed in any diff-scoped scan since the decision. The capability
// may be gone, but PR scans are scoped to changed files and cannot confirm removal.
const revertedNotObservedNote = "not observed in scans since the revert decision; " +
	"PR scans are diff-scoped and do not confirm removal"

// revertedBackfillNote is the stronger caveat for a reverted cap whose CRS row
// was written by the T-15 backfill migration (last_seen_source='backfill'). The
// backfill derives last_seen_at from the diff set — the last scan where the cap
// was novel, not the last scan where it was present. Current presence is unknown:
// no diff-scoped scan has covered this file since the baseline was established.
// This is materially weaker than revertedNotObservedNote, which at least asserts
// that the cap was genuinely undetected in scans after the revert.
const revertedBackfillNote = "revert recorded; current presence unknown " +
	"(pre-observation baseline — no diff-scoped scan has covered this file since)"

// CBOM is the exported Capability Bill of Materials (D-4, D-7).
// Derived live from the SQLite union per request; never reads manifest_history (X-8, D-37).
type CBOM struct {
	SpecVersion    string       `json:"spec_version"              yaml:"spec_version"`
	GeneratedAt    time.Time    `json:"generated_at"              yaml:"generated_at"`
	Repo           string       `json:"repo"                      yaml:"repo"`
	TASSSince      *time.Time   `json:"tass_since"                yaml:"tass_since"`
	Summary        CBOMSummary  `json:"summary"                   yaml:"summary"`
	Capabilities   []CBOMEntry  `json:"capabilities"              yaml:"capabilities"`
	ScanCoverage   ScanCoverage `json:"scan_coverage"             yaml:"scan_coverage"`
	BaselineStatus string       `json:"baseline_status,omitempty" yaml:"baseline_status,omitempty"`
}

// CBOMSummary counts capabilities by status for the auditor's summary section.
type CBOMSummary struct {
	Total                int `json:"total"                 yaml:"total"`
	Confirmed            int `json:"confirmed"             yaml:"confirmed"`
	RevertedNotObserved  int `json:"reverted_not_observed" yaml:"reverted_not_observed"`
	RevertedPresent      int `json:"reverted_present"      yaml:"reverted_present"`
	BasedlinedUnreviewed int `json:"baselined_unreviewed"  yaml:"baselined_unreviewed"`
	UnreviewedMerged     int `json:"unreviewed_merged"     yaml:"unreviewed_merged"`
}

// ScanCoverage carries coverage gap data with an explicit scope label (FF-4).
// Empty Gaps asserts "this scan was complete"; absent would be ambiguous (D-20).
// A true repo-wide coverage picture requires a full-repo scan (OQ-13).
type ScanCoverage struct {
	Scope           string                  `json:"scope"             yaml:"scope"`
	Gaps            []contracts.CoverageGap `json:"gaps"              yaml:"gaps"`
	NotScannedCount int                     `json:"not_scanned_count" yaml:"not_scanned_count"`
}

// CBOMEntry is one capability row. AuthorizedBy is null for baselined/unreviewed caps.
type CBOMEntry struct {
	ID           string                   `json:"id"                   yaml:"id"`
	Name         string                   `json:"name"                 yaml:"name"`
	Category     contracts.CapCategory    `json:"category"             yaml:"category"`
	Source       contracts.DetectionLayer `json:"source"               yaml:"source"`
	Confidence   float64                  `json:"confidence,omitempty" yaml:"confidence,omitempty"`
	Status       string                   `json:"status"               yaml:"status"`
	AuthorizedBy *string                  `json:"authorized_by"        yaml:"authorized_by"`
	ObservedAt   *time.Time               `json:"observed_at"          yaml:"observed_at"` // first_seen_at (P-4)
	Note         string                   `json:"note,omitempty"       yaml:"note,omitempty"`
	Locations    []contracts.CodeLocation `json:"locations,omitempty"  yaml:"locations,omitempty"`
}

// NewCBOMHandler returns an HTTP handler for GET /api/v1/cbom?repo=owner/repo[&format=yaml].
// Must be wrapped in RequireAuthMiddleware by the caller.
func NewCBOMHandler(store storage.Store) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		repo := r.URL.Query().Get("repo")
		if repo == "" {
			http.Error(w, "repo parameter required (owner/repo)", http.StatusBadRequest)
			return
		}
		format := r.URL.Query().Get("format")

		ctx := r.Context()
		repoRec, err := store.FindRepoByName(ctx, repo)
		if err != nil || repoRec == nil {
			http.Error(w, "repository not found", http.StatusNotFound)
			return
		}

		cbom, err := BuildCBOM(ctx, store, repoRec.ID, repoRec.FullName)
		if err != nil {
			slog.Error("cbom: build", "repo", repo, "error", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}

		if format == "yaml" {
			w.Header().Set("Content-Type", "application/yaml")
			w.Header().Set("Content-Disposition",
				fmt.Sprintf(`attachment; filename="cbom-%d.yaml"`, repoRec.ID))
			enc := yaml.NewEncoder(w)
			if err := enc.Encode(cbom); err != nil {
				slog.Error("cbom: yaml encode", "error", err)
			}
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition",
			fmt.Sprintf(`attachment; filename="cbom-%d.json"`, repoRec.ID))
		if err := json.NewEncoder(w).Encode(cbom); err != nil {
			slog.Error("cbom: json encode", "error", err)
		}
	})
}

// BuildCBOM derives the Capability Bill of Materials live from the SQLite union
// per request (X-8, D-37). No manifest_history read. No capabilities_json scan (FF-2).
//
// Five CBOM states (FF-1):
//
//	confirmed            — human confirmed on a merged PR; authorized_by populated
//	reverted_not_observed — human reverted, not re-observed since decision; OQ-13 caveat
//	reverted_present     — human reverted, but observed again after decision (D-33)
//	baselined_unreviewed — tass init baseline; authorized_by null (D-34)
//	unreviewed_merged    — merged without review; authorized_by null (AA-1 fourth branch)
func BuildCBOM(ctx context.Context, store storage.Store, repoID int64, repoFullName string) (*CBOM, error) {
	// T-14b: check baseline status and annotate the CBOM if still in progress.
	var baselineStatus string
	if bs, err := store.GetBaselineStatus(ctx, repoID); err != nil {
		slog.Warn("cbom: get baseline status", "repo", repoFullName, "error", err)
	} else {
		baselineStatus = bs
	}

	decisions, err := store.GetMergedDecisionsByRepo(ctx, repoID)
	if err != nil {
		return nil, fmt.Errorf("buildCBOM: decisions: %w", err)
	}

	knownIDs, err := store.GetKnownCapIDs(ctx, repoID)
	if err != nil {
		return nil, fmt.Errorf("buildCBOM: known IDs: %w", err)
	}

	unreviewedIDs, err := store.GetUnreviewedMergedCapIDs(ctx, repoID)
	if err != nil {
		return nil, fmt.Errorf("buildCBOM: unreviewed merged: %w", err)
	}

	fullSet := make(map[string]struct{}, len(knownIDs)+len(unreviewedIDs))
	for id := range knownIDs {
		fullSet[id] = struct{}{}
	}
	for _, id := range unreviewedIDs {
		fullSet[id] = struct{}{}
	}

	// Coverage gaps: union of baseline scan gaps and latest PR scan gaps.
	// Baseline gaps cover the firstrun 60-file cap — a permanent blindspot until T-14b.
	// PR gaps cover files that couldn't be fetched/compared in the latest PR (transient).
	// Baseline wins when the same path appears in both: "never in capability graph" is
	// a stronger and more permanent signal than "wasn't in this one PR" (T-14a).
	// Dedup by path ensures NotScannedCount never double-counts a file (D-25).
	prGaps, err := store.GetCoverageGapsByLatestMergedScan(ctx, repoID)
	if err != nil {
		return nil, fmt.Errorf("buildCBOM: coverage gaps: %w", err)
	}
	baselineGaps, err := store.GetBaselineCoverageGaps(ctx, repoID)
	if err != nil {
		return nil, fmt.Errorf("buildCBOM: baseline coverage gaps: %w", err)
	}
	seen := make(map[string]struct{}, len(baselineGaps))
	gaps := make([]contracts.CoverageGap, 0, len(prGaps)+len(baselineGaps))
	for _, g := range baselineGaps {
		gaps = append(gaps, g)
		seen[g.Path] = struct{}{}
	}
	for _, g := range prGaps {
		if _, ok := seen[g.Path]; !ok {
			gaps = append(gaps, g)
		}
	}
	tassSince, err := store.GetRepoFirstScan(ctx, repoID)
	if err != nil {
		return nil, fmt.Errorf("buildCBOM: first scan: %w", err)
	}

	// Build baseline status annotation (empty string = complete / N/A).
	cbomBaselineStatus := ""
	if baselineStatus != "complete" && baselineStatus != "none" {
		cbomBaselineStatus = baselineStatus
	}

	if len(fullSet) == 0 {
		sc := newScanCoverage(gaps)
		if cbomBaselineStatus != "" {
			sc.Scope = "baseline_in_progress"
		}
		return &CBOM{
			SpecVersion:    cbomSpecVersion,
			GeneratedAt:    time.Now().UTC(),
			Repo:           repoFullName,
			TASSSince:      tassSince,
			Summary:        CBOMSummary{},
			Capabilities:   []CBOMEntry{},
			ScanCoverage:   sc,
			BaselineStatus: cbomBaselineStatus,
		}, nil
	}

	allIDs := make([]string, 0, len(fullSet))
	for id := range fullSet {
		allIDs = append(allIDs, id)
	}

	metaMap, err := store.GetCapabilityMetadata(ctx, repoID, allIDs)
	if err != nil {
		return nil, fmt.Errorf("buildCBOM: metadata: %w", err)
	}

	crsMap, err := store.GetCRSByCaps(ctx, repoID, allIDs)
	if err != nil {
		return nil, fmt.Errorf("buildCBOM: CRS rows: %w", err)
	}

	var summary CBOMSummary
	entries := make([]CBOMEntry, 0, len(fullSet))

	for capID := range fullSet {
		entry := CBOMEntry{ID: capID}

		if meta, ok := metaMap[capID]; ok {
			entry.Name = meta.Name
			entry.Category = meta.Category
			entry.Source = meta.DetectionLayer
			entry.Confidence = meta.Confidence
			locs := make([]contracts.CodeLocation, len(meta.Locations))
			copy(locs, meta.Locations)
			sort.Slice(locs, func(i, j int) bool {
				if locs[i].File != locs[j].File {
					return locs[i].File < locs[j].File
				}
				return locs[i].Line < locs[j].Line
			})
			entry.Locations = locs

			// DDD-3: Surface "indirect/transitive dependency" as a human-readable Note
			// for dep-layer caps at reduced confidence. Stored confidence alone is invisible
			// to auditors reading the CBOM; the Note makes the signal explicit.
			if entry.Source == contracts.LayerDependency && entry.Confidence > 0 && entry.Confidence < 1.0 && entry.Note == "" {
				entry.Note = "indirect/transitive dependency"
			}
		}

		// observed_at = first_seen_at from CRS (P-4: "first observed by TASS, not first existed").
		if crs, ok := crsMap[capID]; ok {
			t := crs.FirstSeenAt
			entry.ObservedAt = &t
		}

		// Apply five-state status precedence (FF-1).
		if dec, ok := decisions[capID]; ok {
			login := dec.DecidedBy
			entry.AuthorizedBy = &login

			if dec.Decision == contracts.DecisionRevert {
				// reverted_present: re-observed after the revert decision (D-33).
				// Backfill last_seen_at is a lower bound (D-35); guard routes backfill
				// rows to the note path — they cannot confirm re-observation.
				crs, hasCRS := crsMap[capID]
				if hasCRS && crs.LastSeenSource != "backfill" && crs.LastSeenAt.After(dec.DecidedAt) {
					entry.Status = "reverted_present"
					summary.RevertedPresent++
				} else if hasCRS && crs.LastSeenSource == "backfill" {
					// Backfill baseline: current presence genuinely unknown.
					// Distinct from "scanned and not seen" — auditor must not read as clean.
					entry.Status = "reverted_not_observed"
					entry.Note = revertedBackfillNote
					summary.RevertedNotObserved++
				} else {
					// No CRS row, or reliable last_seen_at ≤ decided_at:
					// genuinely not detected in diff-scoped scans since the decision.
					entry.Status = "reverted_not_observed"
					entry.Note = revertedNotObservedNote
					summary.RevertedNotObserved++
				}
			} else {
				entry.Status = "confirmed"
				summary.Confirmed++
			}
		} else if _, inKnown := knownIDs[capID]; inKnown {
			// In known set, no decision → CRS init row (D-34).
			entry.AuthorizedBy = nil
			entry.Status = "baselined_unreviewed"
			summary.BasedlinedUnreviewed++
		} else {
			// Merged without review — the AA-1 fourth branch (D-45).
			entry.AuthorizedBy = nil
			entry.Status = "unreviewed_merged"
			summary.UnreviewedMerged++
		}

		// FFF-1: if evidence was lapsed (lockfile removed), override Note to surface
		// that TASS can no longer verify presence — regardless of human decision state.
		if meta, ok := metaMap[capID]; ok && meta.EvidenceLapsedAt != nil {
			entry.Note = "evidence lapsed — lockfile removed; presence no longer verifiable"
		}

		entries = append(entries, entry)
	}

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].ID < entries[j].ID
	})
	summary.Total = len(entries)

	sc := newScanCoverage(gaps)
	if cbomBaselineStatus != "" {
		sc.Scope = "baseline_in_progress"
	}

	return &CBOM{
		SpecVersion:    cbomSpecVersion,
		GeneratedAt:    time.Now().UTC(),
		Repo:           repoFullName,
		TASSSince:      tassSince,
		Summary:        summary,
		Capabilities:   entries,
		ScanCoverage:   sc,
		BaselineStatus: cbomBaselineStatus,
	}, nil
}

// newScanCoverage builds the ScanCoverage section from a gap slice.
// Counts only GapNotScanned toward NotScannedCount (D-25).
func newScanCoverage(gaps []contracts.CoverageGap) ScanCoverage {
	n := 0
	for _, g := range gaps {
		if g.Kind == contracts.GapNotScanned {
			n++
		}
	}
	return ScanCoverage{
		Scope:           "most_recent_merged_scan",
		Gaps:            gaps,
		NotScannedCount: n,
	}
}
