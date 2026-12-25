package github

import (
	"context"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/tass-security/tass/internal/audit"
	"github.com/tass-security/tass/internal/storage"
	"github.com/tass-security/tass/pkg/contracts"
	"github.com/tass-security/tass/pkg/manifest"
)

// Verifier processes capability verification decisions.
// Called by the HTTP handler (Step 3.6) and will be called by the OAuth-aware
// handler in Phase 4 — decided_by is passed in (from session or request body).
type Verifier struct {
	app     *App
	store   storage.Store
	baseURL string
	emitter *audit.Emitter // may be nil (no-op) when audit log is not configured
}

// NewVerifier constructs a Verifier.
func NewVerifier(app *App, store storage.Store, baseURL string) *Verifier {
	return &Verifier{
		app:     app,
		store:   store,
		baseURL: baseURL,
		emitter: audit.NewEmitter(&storageAuditAdapter{store}),
	}
}

// storageAuditAdapter bridges storage.Store to audit.Storer by converting event types.
type storageAuditAdapter struct{ store storage.Store }

func (a *storageAuditAdapter) SaveAuditEvent(ctx context.Context, evt audit.AuditEvent) error {
	return a.store.SaveAuditEvent(ctx, storage.AuditEvent{
		ID:         evt.ID,
		Ts:         evt.Ts,
		TenantID:   evt.TenantID,
		ActorGHID:  evt.ActorGHID,
		ActorLogin: evt.ActorLogin,
		Repo:       evt.Repo,
		Action:     string(evt.Action),
		TargetID:   evt.TargetID,
		BeforeJSON: evt.BeforeJSON,
		AfterJSON:  evt.AfterJSON,
		IP:         evt.IP,
		UserAgent:  evt.UserAgent,
	})
}

// VerifyResult is returned after processing a decision.
type VerifyResult struct {
	ScanID      string
	AllDecided  bool   // true when every capability now has a decision
	AllConfirmed bool  // true when all decisions are "confirm" (no reverts)
	ManifestSnapshotted bool
	CheckUpdated        bool
}

// Decide records a developer's confirm/revert decision for one capability.
// If this decision completes the set (all capabilities decided), it also:
//   - Commits the updated manifest to the PR branch (confirmed caps only)
//   - Updates the GitHub Check Run
//   - Updates the PR comment
func (v *Verifier) Decide(
	ctx context.Context,
	scanID, capabilityID string,
	decision contracts.VerificationDecision,
	justification, decidedBy string,
) (*VerifyResult, error) {
	log := slog.With("scan_id", scanID, "capability_id", capabilityID, "decision", decision)

	// --- 1. Load scan ---
	scan, err := v.store.GetScan(ctx, scanID)
	if err != nil {
		return nil, fmt.Errorf("verifier: get scan %s: %w", scanID, err)
	}
	if scan == nil {
		return nil, fmt.Errorf("verifier: scan %s not found", scanID)
	}
	if scan.Status == storage.StatusVerified {
		return nil, fmt.Errorf("verifier: scan %s already has all novel capabilities decided", scanID)
	}

	// --- 2. Validate capability ID belongs to this scan ---
	if !containsCap(scan.Capabilities, capabilityID) {
		return nil, fmt.Errorf("verifier: capability %q not found in scan %s", capabilityID, scanID)
	}

	// --- 3. Store decision ---
	decisionID := fmt.Sprintf("dec-%s-%s", scanID, sanitizeID(capabilityID))
	d := storage.VerificationDecision{
		ID:            decisionID,
		ScanID:        scanID,
		CapabilityID:  capabilityID,
		Decision:      decision,
		Justification: justification,
		DecidedBy:     decidedBy,
		DecidedAt:     time.Now().UTC(),
	}
	if err := v.store.SaveDecision(ctx, d); err != nil {
		return nil, fmt.Errorf("verifier: save decision: %w", err)
	}
	log.Info("verifier: decision saved")

	// Emit audit event (non-fatal if it fails — we still process the decision).
	auditAction := audit.ActionCapabilityConfirmed
	if decision == contracts.DecisionRevert {
		auditAction = audit.ActionCapabilityReverted
	}
	// Enrich the actor context with tenant + repo info for the audit record.
	auditCtx := audit.WithActor(ctx, audit.ActorInfo{
		TenantID:   scan.InstallationID,
		ActorLogin: decidedBy,
		Repo:       scan.FullName,
	})
	_ = v.emitter.Emit(auditCtx, auditAction, capabilityID,
		map[string]string{"scan_id": scanID, "decision": "previous"},
		map[string]string{"scan_id": scanID, "decision": string(decision), "justification": justification, "decided_by": decidedBy},
	)

	// --- 4. Check if all capabilities are now decided ---
	allDecisions, err := v.store.GetDecisionsByScan(ctx, scanID)
	if err != nil {
		return nil, fmt.Errorf("verifier: get decisions: %w", err)
	}

	result := &VerifyResult{ScanID: scanID}
	decided := decisionMap(allDecisions)
	allDecided := true
	for _, cap := range scan.Capabilities {
		if _, ok := decided[cap.ID]; !ok {
			allDecided = false
			break
		}
	}
	result.AllDecided = allDecided

	// --- 5. Get installation token + repo info ---
	// Fetched here (before the early-return) so partial decisions can also
	// update the PR comment with live progress. Errors are non-fatal.
	token, tokenErr := v.app.GetInstallationToken(ctx, scan.InstallationID)
	repo, repoErr := v.store.GetRepository(ctx, scan.RepoID)

	var owner, repoName string
	if tokenErr != nil {
		log.Error("verifier: get token (GitHub steps will be skipped)", "error", tokenErr)
	} else if repoErr != nil || repo == nil {
		log.Error("verifier: get repository (GitHub steps will be skipped)", "error", repoErr)
		tokenErr = fmt.Errorf("repo not found") // reuse as gate
	} else {
		var splitErr error
		owner, repoName, splitErr = splitFullName(repo.FullName)
		if splitErr != nil {
			log.Error("verifier: split repo name", "error", splitErr)
			tokenErr = splitErr
		}
	}

	if !allDecided {
		log.Info("verifier: partial — waiting for more decisions",
			"decided", len(decided), "total", len(scan.Capabilities))
		// Update the PR comment with a live progress view so developers can
		// see the running tally without leaving GitHub.
		if tokenErr == nil && scan.CommentID != 0 {
			progressBody := v.renderProgressComment(scanID, scan.Capabilities, decided, v.baseURL)
			commentURL := fmt.Sprintf("%s/repos/%s/%s/issues/comments/%d",
				v.app.base(), owner, repoName, scan.CommentID)
			if _, pErr := v.app.apiPatch(ctx, token, commentURL,
				map[string]any{"body": progressBody}); pErr != nil {
				log.Error("verifier: update progress comment", "error", pErr)
			} else {
				log.Info("verifier: progress comment updated",
					"decided", len(decided), "total", len(scan.Capabilities))
			}
		}
		return result, nil
	}

	// --- All decided — figure out what's confirmed vs reverted ---
	log.Info("verifier: all capabilities decided — finalizing")

	var confirmedCaps []contracts.Capability
	allConfirmed := true
	for _, cap := range scan.Capabilities {
		if decided[cap.ID] == contracts.DecisionConfirm {
			confirmedCaps = append(confirmedCaps, cap)
		} else {
			allConfirmed = false
		}
	}
	result.AllConfirmed = allConfirmed

	// --- 7. Build manifest snapshot from SQLite and save for audit ---
	// I-8: no longer commits tass.manifest.yaml to the PR branch. SQLite is the
	// source of truth. Reconstruct from GetKnownCapIDs + capability_metadata.
	{
		content, snapErr := v.buildManifestSnapshot(ctx, scan, scan.Capabilities, decided, decidedBy)
		if snapErr != nil {
			log.Error("verifier: build manifest snapshot", "error", snapErr)
		} else {
			result.ManifestSnapshotted = true
			snap := storage.ManifestSnapshot{
				ID:          fmt.Sprintf("mh-%d-%d", scan.RepoID, time.Now().UnixMilli()),
				RepoID:      scan.RepoID,
				CommitSHA:   scan.CommitSHA,
				ContentYAML: string(content),
				CommittedBy: decidedBy,
				CommittedAt: time.Now().UTC(),
			}
			if snapErr := v.store.SaveManifestSnapshot(ctx, snap); snapErr != nil {
				log.Error("verifier: save manifest snapshot", "error", snapErr)
			} else {
				log.Info("verifier: manifest snapshot saved")
			}
		}
	}

	// --- 8. Update Check Run ---
	if tokenErr == nil && scan.CheckRunID != 0 {
		conclusion := ConclusionSuccess
		title := "All capabilities verified"
		summary := "Every capability detected in this PR has been reviewed. Manifest updated."

		if !allConfirmed {
			// Some were reverted — dev needs to fix their code
			conclusion = ConclusionActionRequired
			revertCount := len(scan.Capabilities) - len(confirmedCaps)
			title = fmt.Sprintf("%d capability reverted — please review", revertCount)
			summary = fmt.Sprintf(
				"%d of %d capabilities were marked for revert. "+
					"Please remove or replace the flagged code and push a new commit.",
				revertCount, len(scan.Capabilities),
			)
		}

		// No details_url on the final update — all caps are decided, so the
		// verify page is no longer actionable. Empty string omits the field.
		if err := v.app.UpdateCheckRun(ctx, token, owner, repoName,
			scan.CheckRunID, conclusion, title, summary, ""); err != nil {
			log.Error("verifier: update check run", "error", err)
		} else {
			result.CheckUpdated = true
			log.Info("verifier: check run updated", "conclusion", conclusion)
		}
	}

	// --- 9. Update PR comment ---
	if tokenErr == nil && scan.CommentID != 0 {
		updatedBody := v.renderVerifiedComment(scanID, scan.Capabilities, decided, allConfirmed)
		commentURL := fmt.Sprintf("%s/repos/%s/%s/issues/comments/%d",
			v.app.base(), owner, repoName, scan.CommentID)
		if _, err := v.app.apiPatch(ctx, token, commentURL,
			map[string]any{"body": updatedBody}); err != nil {
			log.Error("verifier: update PR comment", "error", err)
		} else {
			log.Info("verifier: PR comment updated")
		}
	}

	// --- 10. Update scan status in storage ---
	newStatus := storage.StatusVerified
	if err := v.store.UpdateScanStatus(ctx, scanID, newStatus); err != nil {
		log.Error("verifier: update scan status", "error", err)
	}

	return result, nil
}

// buildManifestSnapshot reconstructs the full manifest from SQLite state
// without touching the repo branch. Four-branch status model:
//
//	Branch 1: cap has a decision in the current cycle's decided map → confirmed/reverted
//	Branch 2: cap has a decision from a prior merged PR → confirmed/reverted
//	Branch 3: cap is a CRS init row with no decision → confirmed (baselined)
//	Branch 4: cap was detected in this scan but never reviewed → auto_detected
//
// Branch 4 is the load-bearing post-T-4 case: a PR can merge with some caps
// undecided. Those caps must appear in the snapshot as auto_detected rather
// than being silently omitted (D-34 baselined-invisible problem).
func (v *Verifier) buildManifestSnapshot(
	ctx context.Context,
	scan *storage.ScanResult,
	allCaps []contracts.Capability,
	decided map[string]contracts.VerificationDecision,
	decidedBy string,
) ([]byte, error) {
	// Historical decisions from merged PRs (latest per cap).
	historicalDecs, err := v.store.GetMergedDecisionsByRepo(ctx, scan.RepoID)
	if err != nil {
		return nil, fmt.Errorf("buildManifestSnapshot: historical decisions: %w", err)
	}

	// baseKnownIDs = caps from merged-PR decisions + CRS init rows.
	// Used to distinguish branch 3 (init row) from branch 4 (unreviewed scan cap).
	baseKnownIDs, err := v.store.GetKnownCapIDs(ctx, scan.RepoID)
	if err != nil {
		return nil, fmt.Errorf("buildManifestSnapshot: known IDs: %w", err)
	}

	// Full snapshot set = baseline + ALL current scan caps (decided and undecided).
	// Undecided scan caps are not in baseKnownIDs, so they reach branch 4.
	fullSet := make(map[string]struct{}, len(baseKnownIDs)+len(allCaps))
	for id := range baseKnownIDs {
		fullSet[id] = struct{}{}
	}
	for _, cap := range allCaps {
		fullSet[cap.ID] = struct{}{}
	}

	// Collect all IDs for a single metadata lookup.
	allIDs := make([]string, 0, len(fullSet))
	for id := range fullSet {
		allIDs = append(allIDs, id)
	}

	metaMap, err := v.store.GetCapabilityMetadata(ctx, scan.RepoID, allIDs)
	if err != nil {
		return nil, fmt.Errorf("buildManifestSnapshot: metadata: %w", err)
	}

	// Build a lookup from scan caps for fallback metadata when capability_metadata
	// has no row yet (race on very first scan before UpsertCapabilityMetadata runs).
	scanCapByID := make(map[string]contracts.Capability, len(allCaps))
	for _, c := range allCaps {
		scanCapByID[c.ID] = c
	}

	now := time.Now().UTC()
	m := &manifest.Manifest{
		Version:     "1",
		GeneratedAt: now,
		Repo:        scan.FullName,
	}

	for capID := range fullSet {
		var status string
		if dec, ok := decided[capID]; ok {
			// Branch 1: current-cycle decision.
			if dec == contracts.DecisionRevert {
				status = "reverted"
			} else {
				status = "confirmed"
			}
		} else if dec, ok := historicalDecs[capID]; ok {
			// Branch 2: prior merged-PR decision.
			if dec.Decision == contracts.DecisionRevert {
				status = "reverted"
			} else {
				status = "confirmed"
			}
		} else if _, inBase := baseKnownIDs[capID]; inBase {
			// Branch 3: CRS init row — baselined as approved, no decision needed.
			status = "confirmed"
		} else {
			// Branch 4: detected in this scan but not reviewed by any human.
			// Represents the post-T-4 common case: PR merged with undecided caps.
			// auto_detected makes the surface visible to the auditor and PolicyHandler
			// without asserting a human reviewed it (D-34).
			status = "auto_detected"
		}

		entry := manifest.ManifestEntry{
			ID:     capID,
			Status: status,
		}
		if meta, ok := metaMap[capID]; ok {
			entry.Name = meta.Name
			entry.Category = meta.Category
			entry.Source = meta.DetectionLayer
			entry.Confidence = meta.Confidence
			// Z-3: sort locations for byte-stable YAML across scans.
			locs := make([]contracts.CodeLocation, len(meta.Locations))
			copy(locs, meta.Locations)
			sort.Slice(locs, func(i, j int) bool {
				if locs[i].File != locs[j].File {
					return locs[i].File < locs[j].File
				}
				return locs[i].Line < locs[j].Line
			})
			entry.Locations = locs
		} else if sc, ok := scanCapByID[capID]; ok {
			// Metadata not yet written (race on first scan); fall back to scan cap.
			locs := sc.Locations
			if len(locs) == 0 {
				locs = []contracts.CodeLocation{sc.Location}
			}
			sorted := make([]contracts.CodeLocation, len(locs))
			copy(sorted, locs)
			sort.Slice(sorted, func(i, j int) bool {
				if sorted[i].File != sorted[j].File {
					return sorted[i].File < sorted[j].File
				}
				return sorted[i].Line < sorted[j].Line
			})
			entry.Name = sc.Name
			entry.Category = sc.Category
			entry.Source = sc.Source
			entry.Confidence = sc.Confidence
			entry.Locations = sorted
		}

		if status == "confirmed" {
			entry.ConfirmedBy = decidedBy
			entry.ConfirmedAt = &now
		}
		m.Capabilities = append(m.Capabilities, entry)
	}

	// Sort entries for deterministic YAML output (Z-3: locations sorted above per entry).
	sort.Slice(m.Capabilities, func(i, j int) bool {
		return m.Capabilities[i].ID < m.Capabilities[j].ID
	})

	return manifest.Marshal(m)
}

// BuildMergeSnapshot is called by the webhook closed handler when a PR merges
// with some caps still undecided (scan.Status != StatusVerified). It builds and
// saves a manifest snapshot so manifest_history has a record of the merge even
// when the allDecided path in Decide() was never reached.
//
// Undecided caps land as "auto_detected" via branch 4 of buildManifestSnapshot.
// Already-verified scans are skipped — their snapshot was saved by Decide().
func (v *Verifier) BuildMergeSnapshot(ctx context.Context, repoID int64, prNumber int) {
	log := slog.With("repo_id", repoID, "pr", prNumber)

	scans, err := v.store.GetScansByRepo(ctx, repoID, 20)
	if err != nil {
		log.Error("merge snapshot: get scans", "error", err)
		return
	}

	var scan *storage.ScanResult
	for i := range scans {
		if scans[i].PRNumber == prNumber {
			scan = &scans[i]
			break
		}
	}
	if scan == nil {
		return // no scan found for this PR — first-run or scan was dropped
	}
	if scan.Status == storage.StatusVerified {
		return // allDecided path already saved a complete snapshot
	}

	decisions, err := v.store.GetDecisionsByScan(ctx, scan.ID)
	if err != nil {
		log.Error("merge snapshot: get decisions", "error", err)
		return
	}
	decided := decisionMap(decisions)

	content, err := v.buildManifestSnapshot(ctx, scan, scan.Capabilities, decided, "system/merge")
	if err != nil {
		log.Error("merge snapshot: build", "error", err)
		return
	}

	snap := storage.ManifestSnapshot{
		ID:          fmt.Sprintf("mh-%d-%d-merge", repoID, time.Now().UnixMilli()),
		RepoID:      repoID,
		CommitSHA:   scan.CommitSHA,
		ContentYAML: string(content),
		CommittedBy: "system/merge",
		CommittedAt: time.Now().UTC(),
	}
	if err := v.store.SaveManifestSnapshot(ctx, snap); err != nil {
		log.Error("merge snapshot: save", "error", err)
	} else {
		log.Info("merge snapshot: saved for partially-reviewed PR",
			"scan_id", scan.ID, "total_caps", len(scan.Capabilities), "decided", len(decided))
	}
}

// renderProgressComment builds a live-progress PR comment shown after each
// individual decision while the scan is still partially reviewed.
func (v *Verifier) renderProgressComment(
	scanID string,
	caps []contracts.Capability,
	decided map[string]contracts.VerificationDecision,
	baseURL string,
) string {
	total := len(caps)
	confirmed, reverted, pending := 0, 0, 0
	for _, cap := range caps {
		switch decided[cap.ID] {
		case contracts.DecisionConfirm:
			confirmed++
		case contracts.DecisionRevert:
			reverted++
		default:
			pending++
		}
	}

	var b strings.Builder
	fmt.Fprintf(&b, "## TASS — %d/%d Capabilities Reviewed\n\n", total-pending, total)

	// Tally line
	parts := []string{}
	if confirmed > 0 {
		parts = append(parts, fmt.Sprintf("✅ %d confirmed", confirmed))
	}
	if reverted > 0 {
		parts = append(parts, fmt.Sprintf("↩️ %d reverted", reverted))
	}
	if pending > 0 {
		parts = append(parts, fmt.Sprintf("⏳ %d pending", pending))
	}
	fmt.Fprintf(&b, "> %s\n\n", strings.Join(parts, " · "))

	// Per-capability table
	fmt.Fprintf(&b, "| # | Capability | Category | Status |\n")
	fmt.Fprintf(&b, "|---|------------|----------|--------|\n")
	for i, cap := range caps {
		var statusBadge string
		switch decided[cap.ID] {
		case contracts.DecisionConfirm:
			statusBadge = "✅ Confirmed"
		case contracts.DecisionRevert:
			statusBadge = "↩️ Revert"
		default:
			statusBadge = "⏳ Pending"
		}
		fmt.Fprintf(&b, "| %d | %s | %s %s | %s |\n",
			i+1, cap.Name,
			categoryEmoji(cap.Category), formatCategory(cap.Category),
			statusBadge,
		)
	}

	fmt.Fprintf(&b, "\n**[Continue reviewing on TASS](%s/verify/%s)**\n\n", baseURL, scanID)
	fmt.Fprintf(&b, "%s%s -->\n", tassMarkerPrefix, scanID)
	return b.String()
}

// renderVerifiedComment builds the final PR comment after all capabilities are decided.
func (v *Verifier) renderVerifiedComment(
	scanID string,
	caps []contracts.Capability,
	decided map[string]contracts.VerificationDecision,
	allConfirmed bool,
) string {
	var b strings.Builder

	confirmed, reverted := 0, 0
	for _, cap := range caps {
		if decided[cap.ID] == contracts.DecisionConfirm {
			confirmed++
		} else {
			reverted++
		}
	}

	if allConfirmed {
		fmt.Fprintf(&b, "## TASS — All Capabilities Verified ✅\n\n")
		fmt.Fprintf(&b, "Every capability detected in this PR has been confirmed. Manifest updated automatically.\n\n")
	} else {
		fmt.Fprintf(&b, "## TASS — Review Complete (Action Required) ↩️\n\n")
		fmt.Fprintf(&b, "Some capabilities were marked for revert. Please update your code and push a new commit.\n\n")
	}

	// Tally
	parts := []string{fmt.Sprintf("✅ %d confirmed", confirmed)}
	if reverted > 0 {
		parts = append(parts, fmt.Sprintf("↩️ %d reverted", reverted))
	}
	fmt.Fprintf(&b, "> %s\n\n", strings.Join(parts, " · "))

	// Per-row table with decision
	fmt.Fprintf(&b, "| # | Capability | Category | Decision |\n")
	fmt.Fprintf(&b, "|---|------------|----------|----------|\n")
	for i, cap := range caps {
		dec := decided[cap.ID]
		badge := "✅ Confirmed"
		if dec == contracts.DecisionRevert {
			badge = "↩️ Reverted"
		}
		fmt.Fprintf(&b, "| %d | %s | %s %s | %s |\n",
			i+1, cap.Name,
			categoryEmoji(cap.Category), formatCategory(cap.Category),
			badge,
		)
	}

	fmt.Fprintf(&b, "\n%s%s -->\n", tassMarkerPrefix, scanID)
	return b.String()
}

// --- helpers ---

func containsCap(caps []contracts.Capability, id string) bool {
	for _, c := range caps {
		if c.ID == id {
			return true
		}
	}
	return false
}

func decisionMap(decisions []storage.VerificationDecision) map[string]contracts.VerificationDecision {
	m := make(map[string]contracts.VerificationDecision, len(decisions))
	for _, d := range decisions {
		m[d.CapabilityID] = d.Decision
	}
	return m
}

// sanitizeID makes a capability ID safe for use as part of a storage key.
func sanitizeID(id string) string {
	return sanitize(id)
}
