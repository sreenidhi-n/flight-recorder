package github

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"
	"time"

	"github.com/tass-security/tass/internal/contract"
	"github.com/tass-security/tass/internal/scanner"
	"github.com/tass-security/tass/internal/storage"
	"github.com/tass-security/tass/pkg/contracts"
	"github.com/tass-security/tass/pkg/errs"
	"github.com/tass-security/tass/pkg/manifest"
)

// depFilenames is the set of dependency file basenames TASS recognises.
var depFilenames = map[string]struct{}{
	"go.mod":            {},
	"requirements.txt":  {},
	"package.json":      {},
	"poetry.lock":       {},
	"package-lock.json": {},
}

// lockfileEcosystem maps lockfile basenames to ecosystem tokens for GapTransitiveUnanalyzed.
// Path field in CoverageGap uses these tokens — NOT file paths (see GapTransitiveUnanalyzed).
var lockfileEcosystem = map[string]string{
	"poetry.lock":       "python",
	"package-lock.json": "javascript",
}

// ecosystemCapPrefix maps ecosystem tokens to cap ID prefixes for MarkEvidenceLapsed.
var ecosystemCapPrefix = map[string]string{
	"python":     "dep:pypi:",
	"javascript": "dep:npm:",
}

// sourceExts is the set of source file extensions TASS AST-scans.
var sourceExts = map[string]struct{}{
	".go": {},
	".py": {},
	".js": {},
	".mjs": {},
	".cjs": {},
}

// Pipeline wires the GitHub API fetcher to the scanner and storage layer.
// It is the implementation of ScanFunc — called by the webhook handler
// in a background goroutine for each PR event.
type Pipeline struct {
	app     *App
	sc      *scanner.Scanner
	store   storage.Store
	baseURL string // e.g. "https://app.tass.dev" — used in PR comment links
}

// NewPipeline constructs a Pipeline.
// baseURL is the public-facing URL of this TASS instance (e.g. "http://localhost:8080").
// Set via TASS_BASE_URL env var in production.
func NewPipeline(app *App, sc *scanner.Scanner, store storage.Store, baseURL string) *Pipeline {
	if baseURL == "" {
		baseURL = "http://localhost:8080"
	}
	return &Pipeline{app: app, sc: sc, store: store, baseURL: baseURL}
}

// Run executes the full scan pipeline for one PR event.
// Called from a background goroutine — errors are logged, not returned.
func (p *Pipeline) Run(ctx context.Context, req ScanRequest) {
	start := time.Now()
	log := slog.With(
		"repo", req.RepoFullName,
		"pr", req.PRNumber,
		"head_sha", req.HeadSHA[:8],
	)
	log.Info("pipeline: starting scan")

	// Ensure installation + repo exist in storage
	if err := p.ensureRepo(ctx, req); err != nil {
		log.Error("pipeline: ensure repo", "error", err)
		return
	}

	// --- 1. Get installation token ---
	token, err := p.app.GetInstallationToken(ctx, req.InstallationID)
	if err != nil {
		log.Error("pipeline: get installation token", "error", err)
		return
	}

	owner, repo, err := splitFullName(req.RepoFullName)
	if err != nil {
		log.Error("pipeline: split repo name", "error", err)
		return
	}

	// --- 2. Create check run immediately (shows "in progress" on the PR) ---
	checkRunID, err := p.app.CreateCheckRun(ctx, token, owner, repo, req.HeadSHA)
	if err != nil {
		log.Error("pipeline: create check run", "error", err)
		// Non-fatal — continue the scan even if GitHub check fails
	} else {
		log.Info("pipeline: check run created", "check_run_id", checkRunID)
	}

	// --- 3. Fetch changed file list ---
	changedFiles, err := p.app.FetchChangedFiles(ctx, token, owner, repo, req.PRNumber)
	if err != nil {
		log.Error("pipeline: fetch changed files", "error", err)
		p.failCheck(ctx, token, owner, repo, checkRunID, "Failed to fetch changed files")
		return
	}
	log.Info("pipeline: fetched changed files", "count", len(changedFiles))

	// --- 4. Fetch dep files (head + base) ---
	var gaps []contracts.CoverageGap
	headDeps, baseDeps, depGaps, err := p.app.FetchDepFiles(
		ctx, token, owner, repo,
		req.HeadSHA, req.BaseSHA,
		changedFiles, depFilenames,
	)
	if err != nil {
		log.Error("pipeline: fetch dep files", "error", err)
		p.failCheck(ctx, token, owner, repo, checkRunID, "Failed to fetch dependency files")
		return
	}
	gaps = append(gaps, depGaps...)

	// --- 5. Fetch changed source files (head only) ---
	headSources, srcGaps, err := p.app.FetchSourceFiles(
		ctx, token, owner, repo,
		req.HeadSHA, changedFiles, sourceExts,
	)
	if err != nil {
		log.Error("pipeline: fetch source files", "error", err)
		p.failCheck(ctx, token, owner, repo, checkRunID, "Failed to fetch source files")
		return
	}
	gaps = append(gaps, srcGaps...)

	// --- 5b. Fetch base-branch content of the same source files (AP-1 fix) ---
	// baseSources enables Layer 1 base subtraction: novel = caps(HEAD) − caps(BASE) − caps(manifest).
	// GapNotCompared gaps (extension change, base fetch error) are non-fatal: they cause
	// all head caps for that file to be treated as novel (conservative, correct).
	// GapNotScanned gaps (head fetch failed) were already recorded in step 5.
	rulesHash := p.sc.RulesHash()
	baseSources, baseGaps := p.app.FetchBaseSourceFiles(
		ctx, token, owner, repo,
		req.BaseSHA, changedFiles, headSources, sourceExts,
	)
	gaps = append(gaps, baseGaps...)

	// --- 5c. Build baseCapIDsOverride from cache (J-1) ---
	// For each base source file, check if we have cached cap IDs from a prior scan
	// with the same (repo_id, base_sha, path, rules_hash). Cache hits skip the
	// AST scan of the base file inside ScanRemote, saving CPU on push-to-same-base.
	// After ScanRemote, the pipeline stores newly computed base cap IDs in the cache.
	//
	// Track paths where base was unreachable (GapNotCompared or GapStaleSHA) —
	// these have nil content but must NOT be cached as empty (state is unknown).
	// GapStaleSHA (K-1) is a subtype of not-cacheable: modified file absent at base.
	notComparedPaths := make(map[string]struct{})
	for _, g := range baseGaps {
		if g.Kind == contracts.GapNotCompared || g.Kind == contracts.GapStaleSHA {
			notComparedPaths[g.Path] = struct{}{}
		}
	}
	baseCapIDsOverride := make(map[string][]string)
	cacheHitPaths := make(map[string]struct{})
	for path, content := range baseSources {
		if content == nil {
			if _, notCompared := notComparedPaths[path]; notCompared {
				continue // base unreachable — do not cache
			}
			// New file confirmed absent at base: cache empty set so subsequent
			// pushes to the same base SHA skip the re-fetch (J-1).
			baseCapIDsOverride[path] = []string{}
			cacheHitPaths[path] = struct{}{} // treat as warm — no content to scan
			continue
		}
		if ids, ok := p.store.GetBaseCapCache(ctx, req.RepoID, req.BaseSHA, path, rulesHash); ok {
			baseCapIDsOverride[path] = ids
			cacheHitPaths[path] = struct{}{}
		}
	}
	// Remove cache-hit files from baseSources so ScanRemote uses the override instead.
	baseSourcesForScan := make(map[string][]byte, len(baseSources))
	for path, content := range baseSources {
		if _, hit := cacheHitPaths[path]; !hit {
			baseSourcesForScan[path] = content
		}
	}

	// --- 5b. Pre-validate lockfiles — D-19: parse failure must disclose a gap ---
	// A malformed/truncated lockfile must NOT produce an empty dep set (which reads
	// as "no transitive deps" = false completeness). Validate before headFiles is built
	// so ScanRemote never receives the unparseable content.
	for filename, content := range headDeps {
		base := filepath.Base(filename)
		eco, isLockfile := lockfileEcosystem[base]
		if !isLockfile || content == nil {
			continue
		}
		parser, ok := scanner.DefaultRegistry[base]
		if !ok {
			continue
		}
		if _, parseErr := parser.ParseBytes(content); parseErr != nil {
			gaps = append(gaps, contracts.CoverageGap{
				Path:   eco,
				Ref:    req.HeadSHA,
				Reason: fmt.Sprintf("lockfile present but unparseable (%s): %v", filename, parseErr),
				Kind:   contracts.GapTransitiveUnanalyzed,
			})
			delete(headDeps, filename)
			log.Warn("pipeline: lockfile unparseable — emitting gap, excluding from scan (D-19)",
				"file", filename, "ecosystem", eco, "error", parseErr)
		}
	}

	// --- 6. Merge dep + source files into one headFiles map ---
	headFiles := make(map[string][]byte, len(headDeps)+len(headSources))
	for k, v := range headDeps {
		headFiles[k] = v
	}
	for k, v := range headSources {
		headFiles[k] = v
	}
	log.Info("pipeline: fetched files",
		"dep_files", len(headDeps),
		"source_files", len(headSources),
	)

	// --- 7b. Fetch .tassignore from repo root (optional; HEAD ref) ---
	var tassIgnoreContent []byte
	ignoreBytes, ignoreErr := p.app.FetchFileContent(ctx, token, owner, repo, ".tassignore", req.HeadSHA)
	if ignoreErr != nil {
		if !errors.Is(ignoreErr, errs.ErrObjectNotFound) {
			log.Warn("pipeline: fetch .tassignore", "error", ignoreErr)
		}
	} else if ignoreBytes != nil {
		tassIgnoreContent = ignoreBytes
		log.Info("pipeline: loaded .tassignore", "bytes", len(tassIgnoreContent))
	}

	// --- 7c. Fetch tass.contract.yaml from base branch (optional) ---
	// Fetched from BaseSHA so the contract cannot be bypassed by updating it
	// in the same PR as the capability being blocked (AP-8).
	var localContract *contract.Contract
	contractBytes, contractErr := p.app.FetchFileContent(ctx, token, owner, repo, "tass.contract.yaml", req.BaseSHA)
	if contractErr != nil {
		if !errors.Is(contractErr, errs.ErrObjectNotFound) {
			log.Warn("pipeline: fetch tass.contract.yaml", "error", contractErr)
		}
	} else if contractBytes != nil {
		if localContract, contractErr = contract.Load(contractBytes); contractErr != nil {
			log.Warn("pipeline: could not parse tass.contract.yaml, local contract skipped", "error", contractErr)
		} else {
			log.Info("pipeline: loaded tass.contract.yaml", "service", localContract.Service)
		}
	}

	// --- 7d. Fetch org-level global contract from .github repo (optional) ---
	// Global contract takes precedence when merged (enterprise enforcement).
	// Fetch from base SHA of the same ref — the .github repo doesn't have PR branches.
	var globalContract *contract.Contract
	globalBytes, globalErr := p.app.FetchFileContent(ctx, token, owner, ".github", ".github/tass-global-contract.yaml", req.BaseSHA)
	if globalErr != nil {
		if !errors.Is(globalErr, errs.ErrObjectNotFound) {
			log.Warn("pipeline: fetch global contract", "error", globalErr)
		}
	} else if globalBytes != nil {
		if globalContract, globalErr = contract.Load(globalBytes); globalErr != nil {
			log.Warn("pipeline: could not parse .github/tass-global-contract.yaml, global contract skipped", "error", globalErr)
		} else {
			log.Info("pipeline: loaded global contract from .github repo")
		}
	}
	// Merge: global rules override local. Nil-safe — returns non-nil side unchanged.
	activeContract := contract.Merge(globalContract, localContract)

	// --- 8. Run scanner ---
	capSet, err := p.sc.ScanRemote(headFiles, baseDeps, baseSourcesForScan, baseCapIDsOverride, tassIgnoreContent)
	if err != nil {
		log.Error("pipeline: scan remote", "error", err)
		p.failCheck(ctx, token, owner, repo, checkRunID, "Scanner error")
		return
	}
	capSet.CommitSHA = req.HeadSHA

	// --- 8a. Classify LLM egress (D-11 / T-8) ---
	// Pass 1: URL-literal classification — the llm_http_client rule captures all
	// string-literal URL http.Get/Post/etc. calls; ClassifyLLMCaps retains only
	// those whose endpoint matches a known LLM provider (built-in defaults +
	// contract llm_egress / internal_llm_wrappers as URL globs).
	// Pass 2: dep-based wrapper classification — reclassifies Layer 0 dep caps
	// whose module path matches internal_llm_wrappers patterns as llm_execution,
	// surfacing SDK wrapper imports even when the HTTP call is inside the wrapper.
	// Apply to both slices so CRS is not polluted.
	capSet.Capabilities = contract.ClassifyLLMCaps(capSet.Capabilities, activeContract)
	capSet.Capabilities = contract.ClassifyWrapperDeps(capSet.Capabilities, activeContract)
	capSet.AllHeadCapabilities = contract.ClassifyLLMCaps(capSet.AllHeadCapabilities, activeContract)
	capSet.AllHeadCapabilities = contract.ClassifyWrapperDeps(capSet.AllHeadCapabilities, activeContract)
	log.Info("pipeline: scan complete", "capabilities_detected", len(capSet.Capabilities))

	// --- 8b1. EEE-1: baseline lockfile-introduction caps before scan write ---
	// When a lockfile is introduced (base absent, head present), ALL its transitive
	// caps are "newly visible pre-existing deps," not genuinely new.
	// Write them with source='lockfile_introduction' FIRST — PopulateCRS is
	// first-writer-wins for the source field, so this beats the 'scan' write below.
	// GetKnownCapIDs and GetUnreviewedMergedCapIDs both treat lockfile_introduction
	// as baselined (same as 'init') → CBOM routes to baselined_unreviewed.
	for _, f := range changedFiles {
		if f.Status == "removed" {
			continue
		}
		base := filepath.Base(f.Filename)
		if _, isLockfile := lockfileEcosystem[base]; !isLockfile {
			continue
		}
		headContent, hasHead := headDeps[f.Filename]
		if !hasHead || headContent == nil {
			continue
		}
		if baseDeps[f.Filename] != nil {
			continue // base present — normal diff, not introduction
		}
		// Base absent + head present = lockfile introduction (EEE-1).
		parser, ok := scanner.DefaultRegistry[base]
		if !ok {
			continue
		}
		introCaps, parseErr := parser.ParseBytes(headContent)
		if parseErr != nil {
			// D-19: gap was already emitted and file removed from headDeps/headFiles
			// in the pre-ScanRemote lockfile validation block above.
			log.Warn("pipeline: lockfile-introduction parse (non-fatal, gap already disclosed)", "file", f.Filename, "error", parseErr)
			continue
		}
		for i := range introCaps {
			introCaps[i].Location.File = f.Filename
		}
		if crsErr := p.store.PopulateCRS(ctx, req.RepoID, req.HeadSHA, introCaps, "lockfile_introduction"); crsErr != nil {
			log.Warn("pipeline: lockfile-introduction CRS (non-fatal)", "error", crsErr)
		}
		if metaErr := p.store.UpsertCapabilityMetadata(ctx, req.RepoID, introCaps, req.HeadSHA, "lockfile_introduction"); metaErr != nil {
			log.Warn("pipeline: lockfile-introduction metadata (non-fatal)", "error", metaErr)
		}
		log.Info("pipeline: lockfile introduced, baselining transitive caps",
			"file", f.Filename, "count", len(introCaps))
	}

	// --- 8b2. FFF-1: lockfile deletion — re-open gap + mark evidence lapsed ---
	for _, f := range changedFiles {
		if f.Status != "removed" {
			continue
		}
		base := filepath.Base(f.Filename)
		eco, isLockfile := lockfileEcosystem[base]
		if !isLockfile {
			continue
		}
		// Lockfile deleted: coverage gap re-opens; mark caps as no longer verifiable.
		gaps = append(gaps, contracts.CoverageGap{
			Path:   eco, // ecosystem token, NOT a file path (GapTransitiveUnanalyzed)
			Ref:    req.HeadSHA,
			Reason: fmt.Sprintf("lockfile removed (%s) — transitive dependencies no longer verifiable", f.Filename),
			Kind:   contracts.GapTransitiveUnanalyzed,
		})
		prefix, ok := ecosystemCapPrefix[eco]
		if !ok {
			continue
		}
		if lapsedErr := p.store.MarkEvidenceLapsed(ctx, req.RepoID, prefix, time.Now().UTC()); lapsedErr != nil {
			log.Warn("pipeline: mark evidence lapsed (non-fatal)", "ecosystem", eco, "error", lapsedErr)
		}
		log.Info("pipeline: lockfile removed, re-opening coverage gap", "file", f.Filename, "ecosystem", eco)
	}

	// --- 8c. Populate CRS from full head set (T-4b) ---
	if err := p.store.PopulateCRS(ctx, req.RepoID, req.HeadSHA, capSet.AllHeadCapabilities, "scan"); err != nil {
		log.Warn("pipeline: populate CRS (non-fatal)", "error", err)
	}
	if err := p.store.UpsertCapabilityMetadata(ctx, req.RepoID, capSet.AllHeadCapabilities, req.HeadSHA, "scan"); err != nil {
		log.Warn("pipeline: upsert capability metadata (non-fatal)", "error", err)
	}

	// --- 8b. Populate base cap cache for files scanned this run (J-1) ---
	// Store entries for cache misses in baseSourcesForScan.
	// - content != nil: scan it and cache the resulting cap IDs.
	// - content == nil: new file confirmed absent at base; cache empty set so
	//   subsequent pushes skip the re-fetch entirely.
	// notComparedPaths (extension change, fetch error) are excluded — base
	// state is unknown, caching empty would be incorrect.
	// INSERT OR IGNORE prevents overwriting entries from concurrent runs.
	if rulesHash != "" {
		for path, content := range baseSourcesForScan {
			if _, notCompared := notComparedPaths[path]; notCompared {
				continue
			}
			var ids []string
			if content != nil {
				ids = p.sc.ScanBaseCapIDs(content, path)
			} else {
				ids = []string{} // new file — definitively no base caps
			}
			if err2 := p.store.PutBaseCapCache(ctx, req.RepoID, req.BaseSHA, path, rulesHash, ids); err2 != nil {
				log.Warn("pipeline: base cap cache write failed (non-fatal)", "file", path, "err", err2)
			}
		}
	}

	// --- T-15: seed CRS from manifest if pre-T-4b repo has no init rows ---
	if seedErr := p.maybeSeedCRSFromManifest(ctx, token, owner, repo, req.BaseSHA, req.RepoID, log); seedErr != nil {
		log.Warn("pipeline: CRS seeding (non-fatal)", "error", seedErr)
	}

	// --- 9. Derive known caps from SQLite (T-15) ---
	knownIDs, knownErr := p.store.GetKnownCapIDs(ctx, req.RepoID)
	if knownErr != nil {
		log.Warn("pipeline: GetKnownCapIDs failed, treating as empty", "error", knownErr)
		knownIDs = map[string]struct{}{}
	}

	// Between T-15 and I-8: verifier.go still commits tass.manifest.yaml to the PR branch.
	// That file is vestigial from this point — the pipeline no longer reads it for novelty
	// determination. It will remain committed until I-8 removes the write-back.

	var novelCaps []contracts.Capability
	for _, cap := range capSet.Capabilities {
		if _, ok := knownIDs[cap.ID]; !ok {
			novelCaps = append(novelCaps, cap)
		}
	}
	log.Info("pipeline: diff complete", "novel_capabilities", len(novelCaps))

	// --- 9c. Classify novel caps as Group A (new) vs Group B (re-surfacing) ---
	var capAges map[string]int // cap_id → days unreviewed (0 = Group A)
	var revertedPresent []contracts.Capability
	if len(novelCaps) > 0 {
		novelIDs := make([]string, len(novelCaps))
		for i, c := range novelCaps {
			novelIDs[i] = c.ID
		}
		crsRows, crsErr := p.store.GetCRSByCaps(ctx, req.RepoID, novelIDs)
		if crsErr != nil {
			log.Warn("pipeline: get CRS for novel caps (non-fatal)", "error", crsErr)
		}
		capAges = make(map[string]int, len(novelCaps))
		now := time.Now().UTC()
		for _, cap := range novelCaps {
			if row, ok := crsRows[cap.ID]; ok {
				days := int(now.Sub(row.FirstSeenAt).Hours() / 24)
				if days > 0 {
					capAges[cap.ID] = days
				}
			}
		}
	}

	// --- 9d. Detect reverted-but-still-present caps ---
	revertedPresentRows, _ := p.store.GetRevertedPresentCaps(ctx, req.RepoID)
	for _, row := range revertedPresentRows {
		// Look up the full Capability object from recent scans if possible.
		// We only need minimal data for the comment, so build from CRS row.
		revertedPresent = append(revertedPresent, contracts.Capability{
			ID: row.CapID,
		})
	}

	// --- 9b. Contract check — mark hard-block violations on novel capabilities ---
	var contractViolations []contract.Violation
	if activeContract != nil && len(novelCaps) > 0 {
		contractViolations = activeContract.Check(novelCaps)
		if len(contractViolations) > 0 {
			// Mark individual capabilities that have per-cap violations.
			violatedIDs := contract.ViolatedIDs(contractViolations)
			for i := range novelCaps {
				if reason, ok := violatedIDs[novelCaps[i].ID]; ok {
					novelCaps[i].ContractViolated = true
					novelCaps[i].ContractViolationReason = reason
				}
			}
			log.Info("pipeline: contract violations found", "count", len(contractViolations))
		}
	}

	// --- 10. Build scan ID and store result ---
	scanID := fmt.Sprintf("scan-%s-%d-%s", sanitize(req.RepoFullName), req.PRNumber, req.HeadSHA[:8])
	durationMS := time.Since(start).Milliseconds()

	// --- 11. Post PR comment ---
	commentBody := RenderComment(scanID, novelCaps, contractViolations, gaps, p.baseURL, capAges, revertedPresent)
	commentID, err := p.app.CreateOrUpdateComment(ctx, token, owner, repo, req.PRNumber, commentBody)
	if err != nil {
		log.Error("pipeline: post PR comment", "error", err)
		// Non-fatal — scan still stored
	} else {
		log.Info("pipeline: PR comment posted", "comment_id", commentID)
	}

	// --- 12. Update check run ---
	if checkRunID != 0 {
		// D-25 / K-1 thresholds: two distinct operational failure modes.
		//   notScannedCount  — head fetch failed; file genuinely unexamined.
		//   staleSHACount    — modified file absent at base (contradiction). K-1.
		// Both are counted against attemptedSourceFiles; each fires independently.
		notScannedCount := 0
		staleSHACount := 0
		for _, g := range gaps {
			switch g.Kind {
			case contracts.GapNotScanned:
				notScannedCount++
			case contracts.GapStaleSHA:
				staleSHACount++
			}
		}
		attemptedSourceFiles := 0
		for _, f := range changedFiles {
			if f.Status == "removed" {
				continue
			}
			if _, ok := sourceExts[filepath.Ext(f.Filename)]; ok {
				attemptedSourceFiles++
			}
		}

		conclusion := determineConclusion(
			len(novelCaps), len(contractViolations),
			staleSHACount, notScannedCount, attemptedSourceFiles,
			activeContract,
		)
		if conclusion == ConclusionFailure {
			log.Warn("pipeline: check run failure",
				"violations", len(contractViolations),
				"stale_sha", staleSHACount,
				"not_scanned", notScannedCount,
				"attempted", attemptedSourceFiles)
		}

		// Build title and summary — failure titles must make the category
		// unambiguous at a glance (I-7 / L-2): is this edit-code or re-run?
		var title, summary string
		switch {
		case attemptedSourceFiles > 0 && staleSHACount*2 > attemptedSourceFiles:
			title = OperationalFailureTitle("stale_sha")
			summary = fmt.Sprintf(
				"TASS could not compare capabilities: %d of %d changed source files were absent at the base SHA. "+
					"This indicates a stale or force-pushed base commit. Push to re-trigger the scan.",
				staleSHACount, attemptedSourceFiles)
			if len(gaps) > 0 {
				summary += fmt.Sprintf("\n\n⚠️ %d file(s) had fetch issues — see PR comment for details.", len(gaps))
			}
		case attemptedSourceFiles > 0 && notScannedCount*2 > attemptedSourceFiles:
			title = OperationalFailureTitle("coverage")
			summary = fmt.Sprintf(
				"TASS could not fetch %d of %d changed source files at head. "+
					"This is an operational issue, not a problem with the code. Push to re-trigger.",
				notScannedCount, attemptedSourceFiles)
			if len(gaps) > 0 {
				summary += fmt.Sprintf("\n\n⚠️ %d file(s) had fetch issues — see PR comment for details.", len(gaps))
			}
		case len(contractViolations) > 0:
			title = PolicyFailureTitle(len(contractViolations))
			_, summary = CheckSummary(len(novelCaps), scanID, p.baseURL, false, gaps)
		default:
			blocking := conclusion == ConclusionActionRequired
			title, summary = CheckSummary(len(novelCaps), scanID, p.baseURL, blocking, gaps)
		}

		// Set details_url so the GitHub "Details" button links directly to the
		// TASS verify page when novel capabilities are present.
		detailsURL := ""
		if len(novelCaps) > 0 {
			detailsURL = p.baseURL + "/verify/" + scanID
		}
		if err := p.app.UpdateCheckRun(ctx, token, owner, repo, checkRunID, conclusion, title, summary, detailsURL); err != nil {
			log.Error("pipeline: update check run", "error", err)
		} else {
			log.Info("pipeline: check run updated", "conclusion", conclusion)
		}
	}

	// --- 13. Store scan result (with check + comment IDs for Step 3.6) ---
	scanResult := storage.ScanResult{
		ID:             scanID,
		RepoID:         req.RepoID,
		InstallationID: req.InstallationID,
		PRNumber:       req.PRNumber,
		HeadBranch:     req.HeadBranch,
		CommitSHA:      req.HeadSHA,
		BaseSHA:        req.BaseSHA,
		ScannedAt:      time.Now().UTC(),
		ScanDurationMS: durationMS,
		Capabilities:   novelCaps,
		NovelCount:     len(novelCaps),
		Status:         storage.StatusPending,
		CheckRunID:     checkRunID,
		CommentID:      commentID,
		CoverageGaps:   gaps,
	}

	if err := p.store.SaveScan(ctx, scanResult); err != nil {
		log.Error("pipeline: save scan result", "error", err)
		return
	}

	// Persist coverage gaps alongside the scan record (OQ-7).
	if len(gaps) > 0 {
		if err := p.store.SaveCoverageGaps(ctx, scanID, gaps); err != nil {
			log.Warn("pipeline: save coverage gaps (non-fatal)", "error", err)
		}
	}

	// Record which cap IDs appeared in this scan's diff set for FF-2-compliant
	// unreviewed_merged detection in the CBOM export (no capabilities_json scan).
	if len(novelCaps) > 0 {
		if err := p.store.SaveScanCapabilityIDs(ctx, scanID, novelCaps); err != nil {
			log.Warn("pipeline: save scan capability IDs (non-fatal)", "error", err)
		}
	}

	// Record first-scan timestamp (no-op if already set).
	if err := p.store.SetFirstScanAt(ctx, req.InstallationID, time.Now().UTC()); err != nil {
		log.Warn("pipeline: set first scan at", "error", err)
	}

	log.Info("pipeline: complete",
		"scan_id", scanID,
		"novel_count", len(novelCaps),
		"duration_ms", durationMS,
	)
}

// determineConclusion computes the check run conclusion from scan results.
//
// Priority order (first match wins):
//  1. Operational failure — stale SHA (K-1) or coverage threshold (D-25).
//     Resolvable by re-running; never indicates a problem with the code.
//  2. Policy failure — contract violation. Always fires regardless of block_on
//     (contract_violation is never optional; listing it in block_on would imply
//     otherwise, which is a bypass path — L-1 / D-6).
//  3. Opt-in capability gate — novel caps present AND block_on: [novel_capability].
//  4. Success — all other cases, including novel-but-permitted caps (I-7 / D-6).
func determineConclusion(
	novelCount int,
	violationCount int,
	staleSHACount int,
	notScannedCount int,
	attemptedSourceFiles int,
	activeContract *contract.Contract,
) CheckConclusion {
	if attemptedSourceFiles > 0 && staleSHACount*2 > attemptedSourceFiles {
		return ConclusionFailure // operational: stale base SHA
	}
	if attemptedSourceFiles > 0 && notScannedCount*2 > attemptedSourceFiles {
		return ConclusionFailure // operational: coverage threshold (D-25)
	}
	if violationCount > 0 {
		return ConclusionFailure // policy: contract violation
	}
	if novelCount > 0 && activeContract.BlocksOnNovelCap() {
		return ConclusionActionRequired // opt-in: novel_capability in block_on
	}
	return ConclusionSuccess
}

// failCheck updates a check run to failure with a brief message.
// Used when the pipeline itself errors before producing results.
func (p *Pipeline) failCheck(ctx context.Context, token, owner, repo string, checkRunID int64, reason string) {
	if checkRunID == 0 {
		return
	}
	_ = p.app.UpdateCheckRun(ctx, token, owner, repo, checkRunID,
		ConclusionFailure, "TASS scan error", reason, "")
}

// ensureRepo upserts the installation and repository records into storage.
func (p *Pipeline) ensureRepo(ctx context.Context, req ScanRequest) error {
	// Upsert installation (we may not have seen this one yet if it was installed
	// before this server started, or if the installation event was missed)
	inst := storage.Installation{
		ID: req.InstallationID,
		// AccountLogin/Type not available from ScanRequest — will be filled on
		// installation events. Here we just ensure the row exists.
		AccountLogin: "unknown",
		AccountType:  "unknown",
	}
	if existing, _ := p.store.GetInstallation(ctx, req.InstallationID); existing != nil {
		inst = *existing // preserve existing data
	}
	if err := p.store.UpsertInstallation(ctx, inst); err != nil {
		return fmt.Errorf("upsert installation: %w", err)
	}

	// Upsert repository
	_, defaultBranch, _ := strings.Cut(req.BaseBranch, "/")
	if defaultBranch == "" {
		defaultBranch = req.BaseBranch
	}
	repo := storage.Repository{
		ID:             req.RepoID,
		InstallationID: req.InstallationID,
		FullName:       req.RepoFullName,
		DefaultBranch:  defaultBranch,
	}
	if err := p.store.UpsertRepository(ctx, repo); err != nil {
		return fmt.Errorf("upsert repository: %w", err)
	}
	return nil
}

func splitFullName(fullName string) (owner, repo string, err error) {
	parts := strings.SplitN(fullName, "/", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", fmt.Errorf("invalid repo full name: %q", fullName)
	}
	return parts[0], parts[1], nil
}

// sanitize replaces characters that would be awkward in a scan ID.
func sanitize(s string) string {
	return strings.NewReplacer("/", "-", " ", "-").Replace(s)
}

// ScanFunc returns a ScanFunc backed by this pipeline, suitable for
// passing to NewHandler.
func (p *Pipeline) ScanFunc() ScanFunc {
	return p.Run
}

// knownDepFilenames returns the set of dependency file basenames for use by
// fetch helpers. Exposed so serve.go doesn't need to duplicate the list.
func KnownDepFilenames() map[string]struct{} {
	result := make(map[string]struct{}, len(depFilenames))
	for k := range depFilenames {
		result[k] = struct{}{}
	}
	return result
}

// KnownSourceExts returns the set of source extensions for use by fetch helpers.
func KnownSourceExts() map[string]struct{} {
	result := make(map[string]struct{}, len(sourceExts))
	for k := range sourceExts {
		result[k] = struct{}{}
	}
	return result
}

// maybeSeedCRSFromManifest seeds capability_review_state with source='init' from
// the committed manifest file if the repo has prior scans but no init rows.
// This is a one-time bootstrap for repos that ran firstrun before T-4b.
// Non-fatal: all errors are returned to the caller for logging.
func (p *Pipeline) maybeSeedCRSFromManifest(
	ctx context.Context, token, owner, repo, baseSHA string, repoID int64, log *slog.Logger,
) error {
	hasScans, hasInit, err := p.store.CRSSeedingNeeded(ctx, repoID)
	if err != nil {
		return err
	}
	if !hasScans || hasInit {
		return nil // new repo or already seeded
	}

	content, err := p.app.FetchFileContent(ctx, token, owner, repo, "tass.manifest.yaml", baseSHA)
	if err != nil {
		if errors.Is(err, errs.ErrObjectNotFound) {
			log.Warn("T-15 seeding: no manifest at base — firstrun PR may not have merged; caps will appear novel until tass init is run manually",
				"repo", owner+"/"+repo)
			return nil
		}
		return fmt.Errorf("T-15 seeding: fetch manifest: %w", err)
	}

	mf, err := manifest.LoadBytes(content)
	if err != nil {
		return fmt.Errorf("T-15 seeding: parse manifest: %w", err)
	}

	now := time.Now()
	var entries []storage.CRSSeedEntry
	for _, e := range mf.Capabilities {
		if e.ID == "" {
			continue
		}
		locsJSON := "[]"
		if len(e.Locations) > 0 {
			if b, err := json.Marshal(e.Locations); err == nil {
				locsJSON = string(b)
			}
		}
		entries = append(entries, storage.CRSSeedEntry{
			CapID:          e.ID,
			Name:           e.Name,
			Category:       e.Category,
			DetectionLayer: e.Source,
			Confidence:     e.Confidence,
			LocationsJSON:  locsJSON,
		})
	}

	if err := p.store.SeedCRSInit(ctx, repoID, entries, now); err != nil {
		return fmt.Errorf("T-16 seeding: insert CRS+metadata: %w", err)
	}
	log.Info("T-16 seeding: bootstrapped CRS and metadata from manifest",
		"repo", owner+"/"+repo, "count", len(entries))
	return nil
}

