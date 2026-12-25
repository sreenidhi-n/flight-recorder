package mitigation

import (
	"context"
	"fmt"
	"sort"

	"github.com/tass-security/tass/internal/storage"
	"github.com/tass-security/tass/pkg/contracts"
	"github.com/tass-security/tass/pkg/errs"
)

// ForCap is the single shared resolve+generate path for on-demand mitigation (T-10).
//
// It looks up the capability via GetCapabilityMetadata (deterministic: first-writer-wins
// for Name and Category — D-43/D-71), picks the sort-stable primary location (Z-3 sort
// key: file ASC, line ASC), and calls GenerateMitigationDataFromCap.
//
// CLI, API, and /graph all call this function; no per-surface lookup or generation logic
// exists (cross-surface guarantee — AAA-2/BBB-2).
//
// Returns errs.ErrCapabilityNotFound when the cap has no capability_metadata row for
// the repo. This is distinct from the cap never having been scanned (the row may simply
// not have been upserted yet for older repos — callers should surface a helpful message).
func ForCap(ctx context.Context, store storage.Store, repoID int64, capID string) (MitigationData, error) {
	metas, err := store.GetCapabilityMetadata(ctx, repoID, []string{capID})
	if err != nil {
		return MitigationData{}, fmt.Errorf("mitigation: ForCap lookup %s: %w", capID, err)
	}
	meta, ok := metas[capID]
	if !ok {
		return MitigationData{}, errs.ErrCapabilityNotFound
	}
	return GenerateMitigationDataFromCap(capFromMeta(meta)), nil
}

// capFromMeta converts a CapabilityMeta row to a contracts.Capability for generation.
//
// Locations is last-writer-wins in capability_metadata and arrives in AST-walk insertion
// order, which can differ between re-scans of the same cap at the same call sites (CCC-1).
// Picking Locations[0] from an unsorted array would produce a different primary location
// after each re-scan → different Snippet (Location is embedded in IaC templates) → D-2
// violation on a control artifact.
//
// Fix: sort a copy of Locations by (File ASC, Line ASC) — the Z-3 sort discipline from
// verifier.go — before picking [0]. The primary location is always the first call site
// in lexicographic source order, stable across any re-scan.
func capFromMeta(m storage.CapabilityMeta) contracts.Capability {
	cap := contracts.Capability{
		ID:         m.CapID,
		Name:       m.Name,
		Category:   m.Category,
		Source:     m.DetectionLayer,
		Confidence: m.Confidence,
	}
	if len(m.Locations) > 0 {
		locs := make([]contracts.CodeLocation, len(m.Locations))
		copy(locs, m.Locations)
		sort.Slice(locs, func(i, j int) bool {
			if locs[i].File != locs[j].File {
				return locs[i].File < locs[j].File
			}
			return locs[i].Line < locs[j].Line
		})
		cap.Location = locs[0]
	}
	return cap
}
