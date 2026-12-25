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

const setupBranchName = "tass/initial-manifest"

// maxBaselineFiles is the ceiling for source files fetched during the async baseline.
// Raised from the old 60-file cap to 500 (T-14b).
const maxBaselineFiles = 500

// progressBatchSize is how many files are fetched between BumpBaselineProgress calls.
const progressBatchSize = 10

// FirstRunResult is returned per-repo after the initial manifest PR is created.
type FirstRunResult struct {
	FullName string
	PRURL    string
	Err      error
}

// FirstRunPipeline handles the installation.created event:
// for each selected repo it scans the default branch, generates tass.manifest.yaml,
// and opens an initial setup PR.
type FirstRunPipeline struct {
	app     *App
	sc      *scanner.Scanner
	store   storage.Store
	baseURL string
}

// NewFirstRunPipeline constructs a FirstRunPipeline.
func NewFirstRunPipeline(app *App, sc *scanner.Scanner, store storage.Store, baseURL string) *FirstRunPipeline {
	return &FirstRunPipeline{app: app, sc: sc, store: store, baseURL: baseURL}
}

// SetupRepo writes the repositories row and a fresh pending baseline row
// synchronously. Must be called before DispatchBaseline. Idempotent: calls
// ResetBaseline first, so re-install always produces a fresh baseline.
func (p *FirstRunPipeline) SetupRepo(ctx context.Context, installationID int64, repo InstallationRepo) error {
	parts := strings.SplitN(repo.FullName, "/", 2)
	if len(parts) != 2 {
		return fmt.Errorf("firstrun: invalid repo full_name %q", repo.FullName)
	}
	owner, repoName := parts[0], parts[1]

	token, err := p.app.GetInstallationToken(ctx, installationID)
	if err != nil {
		return fmt.Errorf("firstrun: get token for %s: %w", repo.FullName, err)
	}

	meta, err := p.fetchRepoMeta(ctx, token, owner, repoName)
	if err != nil {
		return fmt.Errorf("firstrun: fetch repo meta %s: %w", repo.FullName, err)
	}

	// Check if manifest already exists — skip setup if so.
	existing, existErr := p.app.FetchFile(ctx, token, owner, repoName, manifestPath, meta.defaultBranch)
	if existErr != nil && !errors.Is(existErr, errs.ErrObjectNotFound) {
		return fmt.Errorf("firstrun: check manifest %s: %w", repo.FullName, existErr)
	}
	if existing != nil {
		slog.Info("firstrun: manifest already exists, skipping", "repo", repo.FullName)
		p.upsertRepo(ctx, installationID, repo, meta)
		return nil
	}

	// Reset any stale baseline before writing new pending row.
	if err := p.store.ResetBaseline(ctx, repo.ID); err != nil {
		return fmt.Errorf("firstrun: reset baseline %s: %w", repo.FullName, err)
	}

	p.upsertRepo(ctx, installationID, repo, meta)

	baselineScanID := fmt.Sprintf("scan-init-%d", repo.ID)
	if err := p.store.SaveBaselineScan(ctx, storage.ScanResult{
		ID:             baselineScanID,
		RepoID:         repo.ID,
		InstallationID: installationID,
		HeadBranch:     meta.defaultBranch,
		CommitSHA:      meta.headSHA,
		ScannedAt:      time.Now().UTC(),
	}); err != nil {
		return fmt.Errorf("firstrun: save pending baseline %s: %w", repo.FullName, err)
	}
	return nil
}

// DispatchBaseline launches the async baseline scan goroutine for a repo.
// SetupRepo must be called first. Safe to call multiple times: the goroutine
// claims via ClaimBaseline (atomic UPDATE WHERE last_progress_at IS NULL);
// only one goroutine proceeds.
func (p *FirstRunPipeline) DispatchBaseline(installationID int64, repo InstallationRepo) {
	go p.runBaseline(context.Background(), installationID, repo)
}

// runBaseline is the async goroutine that performs the full baseline scan.
func (p *FirstRunPipeline) runBaseline(ctx context.Context, installationID int64, repo InstallationRepo) {
	baselineScanID := fmt.Sprintf("scan-init-%d", repo.ID)

	// Atomic claim: pending (unclaimed) -> pending (claimed, last_progress_at set).
	// Only one goroutine wins. Loser exits cleanly.
	claimed, err := p.store.ClaimBaseline(ctx, baselineScanID)
	if err != nil {
		slog.Error("firstrun: claim baseline", "repo", repo.FullName, "error", err)
		return
	}
	if !claimed {
		slog.Info("firstrun: baseline already claimed, exiting", "repo", repo.FullName)
		return
	}

	parts := strings.SplitN(repo.FullName, "/", 2)
	owner, repoName := parts[0], parts[1]

	token, err := p.app.GetInstallationToken(ctx, installationID)
	if err != nil {
		slog.Error("firstrun: get token", "repo", repo.FullName, "error", err)
		return
	}

	meta, err := p.fetchRepoMeta(ctx, token, owner, repoName)
	if err != nil {
		slog.Error("firstrun: fetch repo meta", "repo", repo.FullName, "error", err)
		return
	}

	// Paginated source file collection with liveness bumps.
	sourceFiles, sourceGaps, ok := p.collectSourceFilesPaginated(ctx, token, owner, repoName, meta.headSHA, baselineScanID)
	if !ok {
		// Self-terminated due to sweep reclaim (BumpBaselineProgress returned false).
		return
	}

	// Dep files (unbounded small set).
	depFiles := p.collectDepFiles(ctx, token, owner, repoName, meta.defaultBranch)

	// Pre-validate lockfiles — D-19: parse failure must disclose a gap, not produce
	// an empty dep set (false completeness). Remove before headFiles is built so
	// ScanRemote never sees the unparseable content.
	var transitiveParseGaps []contracts.CoverageGap
	for filename, content := range depFiles {
		base := filepath.Base(filename)
		eco, isLockfile := lockfileEcosystem[base]
		if !isLockfile || content == nil {
			continue
		}
		p2, ok := scanner.DefaultRegistry[base]
		if !ok {
			continue
		}
		if _, parseErr := p2.ParseBytes(content); parseErr != nil {
			transitiveParseGaps = append(transitiveParseGaps, contracts.CoverageGap{
				Path:   eco,
				Ref:    meta.headSHA,
				Reason: fmt.Sprintf("lockfile present but unparseable (%s): %v", filename, parseErr),
				Kind:   contracts.GapTransitiveUnanalyzed,
			})
			delete(depFiles, filename)
			slog.Warn("firstrun: lockfile unparseable — emitting gap (D-19)", "file", filename, "ecosystem", eco, "error", parseErr)
		}
	}

	headFiles := make(map[string][]byte, len(depFiles)+len(sourceFiles))
	for k, v := range depFiles {
		headFiles[k] = v
	}
	for k, v := range sourceFiles {
		headFiles[k] = v
	}

	// .tassignore
	var tassIgnoreContent []byte
	ignoreBytes, ignoreErr := p.app.FetchFileContent(ctx, token, owner, repoName, ".tassignore", meta.headSHA)
	if ignoreErr == nil && ignoreBytes != nil {
		tassIgnoreContent = ignoreBytes
	}

	cs, _ := p.sc.ScanRemote(headFiles, nil, nil, nil, tassIgnoreContent)
	// Classify LLM egress: firstrun has no contract yet, so built-in defaults only (D-11/T-8).
	if cs != nil {
		cs.Capabilities = contract.ClassifyLLMCaps(cs.Capabilities, nil)
		cs.AllHeadCapabilities = contract.ClassifyLLMCaps(cs.AllHeadCapabilities, nil)
	}
	var caps []contracts.Capability
	if cs != nil {
		caps = cs.Capabilities
	}

	// Detect ecosystems with dep files but no lockfile — emit GapTransitiveUnanalyzed.
	// One gap per ecosystem. The Path field holds an ecosystem token, not a file path.
	// Note: lockfiles removed above due to parse failure are excluded from depFiles,
	// so the checks below would also fire. Deduplicate by checking transitiveParseGaps
	// hasn't already covered this ecosystem.
	parseGapEcos := make(map[string]struct{}, len(transitiveParseGaps))
	for _, g := range transitiveParseGaps {
		parseGapEcos[g.Path] = struct{}{}
	}
	var transitiveGaps []contracts.CoverageGap
	if _, hasPython := depFiles["requirements.txt"]; hasPython {
		if _, hasLock := depFiles["poetry.lock"]; !hasLock {
			if _, alreadyGapped := parseGapEcos["python"]; !alreadyGapped {
				transitiveGaps = append(transitiveGaps, contracts.CoverageGap{
					Path:   "python", // ecosystem token, NOT a file path
					Kind:   contracts.GapTransitiveUnanalyzed,
					Reason: "poetry.lock absent — Python transitive dependencies unanalyzed",
				})
			}
		}
	}
	if _, hasJS := depFiles["package.json"]; hasJS {
		if _, hasLock := depFiles["package-lock.json"]; !hasLock {
			if _, alreadyGapped := parseGapEcos["javascript"]; !alreadyGapped {
				transitiveGaps = append(transitiveGaps, contracts.CoverageGap{
					Path:   "javascript", // ecosystem token
					Kind:   contracts.GapTransitiveUnanalyzed,
					Reason: "package-lock.json absent — JavaScript transitive dependencies unanalyzed",
				})
			}
		}
	}
	sourceGaps = append(sourceGaps, transitiveGaps...)
	sourceGaps = append(sourceGaps, transitiveParseGaps...)

	// Write CRS and metadata (non-fatal).
	if cs != nil && len(cs.AllHeadCapabilities) > 0 {
		if err := p.store.PopulateCRS(ctx, repo.ID, meta.headSHA, cs.AllHeadCapabilities, "init"); err != nil {
			slog.Warn("firstrun: populate CRS (non-fatal)", "repo", repo.FullName, "error", err)
		}
		if err := p.store.UpsertCapabilityMetadata(ctx, repo.ID, cs.AllHeadCapabilities, meta.headSHA, "init"); err != nil {
			slog.Warn("firstrun: upsert capability metadata (non-fatal)", "repo", repo.FullName, "error", err)
		}
	}

	// Generate manifest and open setup PR.
	mf := manifest.FromCapabilitySet(contracts.CapabilitySet{Capabilities: caps}, repo.FullName)
	manifestBytes, err := manifest.Marshal(mf)
	if err != nil {
		slog.Error("firstrun: marshal manifest", "repo", repo.FullName, "error", err)
		return
	}
	if err := p.app.CreateBranch(ctx, token, owner, repoName, setupBranchName, meta.headSHA); err != nil {
		slog.Error("firstrun: create branch", "repo", repo.FullName, "error", err)
		return
	}
	if err := p.app.CommitManifest(ctx, token, owner, repoName, setupBranchName, manifestBytes, "", 0); err != nil {
		slog.Error("firstrun: commit manifest", "repo", repo.FullName, "error", err)
		return
	}
	dashboardURL := p.baseURL + "/dashboard"
	prURL, err := p.app.CreateSetupPR(ctx, token, owner, repoName, setupBranchName, meta.defaultBranch, caps, dashboardURL)
	if err != nil {
		slog.Error("firstrun: create PR", "repo", repo.FullName, "error", err)
		return
	}
	slog.Info("firstrun: manifest PR opened", "repo", repo.FullName, "pr_url", prURL)

	// Extract cap IDs for FinalizeBaseline.
	capIDs := make([]string, 0, len(caps))
	if cs != nil {
		for _, c := range cs.AllHeadCapabilities {
			capIDs = append(capIDs, c.ID)
		}
	}

	// FinalizeBaseline: last cap IDs + coverage gaps + status='verified' in one transaction.
	if err := p.store.FinalizeBaseline(ctx, baselineScanID, capIDs, sourceGaps); err != nil {
		slog.Error("firstrun: finalize baseline", "repo", repo.FullName, "error", err)
		return
	}
	slog.Info("firstrun: baseline complete", "repo", repo.FullName, "caps", len(caps), "gaps", len(sourceGaps))
}

// collectSourceFilesPaginated fetches source files from the repo tree for Layer 1 AST scanning.
// Ceiling is maxBaselineFiles (500). After each progressBatchSize files, calls BumpBaselineProgress.
// If BumpBaselineProgress returns false (sweep reclaimed), returns (nil, nil, false) to signal
// self-termination. Returns (files, gaps, true) on normal completion.
//
// Selection order (D-63): GitHub's Git Trees API returns entries in path-lexicographic order
// (Git tree object format). The first 500 scannable files in this traversal are fetched.
// Same commit SHA → same selection every run (deterministic). Files beyond the ceiling are
// emitted as GapNotScanned with a reason string that names the selection criterion, so
// auditors can identify exactly which paths were not covered.
func (p *FirstRunPipeline) collectSourceFilesPaginated(
	ctx context.Context, token, owner, repoName, sha, scanID string,
) (map[string][]byte, []contracts.CoverageGap, bool) {
	result := make(map[string][]byte)
	var gaps []contracts.CoverageGap

	treeURL := fmt.Sprintf("%s/repos/%s/%s/git/trees/%s?recursive=1", p.app.base(), owner, repoName, sha)
	var tree struct {
		Tree []struct {
			Path string `json:"path"`
			Type string `json:"type"`
		} `json:"tree"`
	}
	if err := p.app.apiGet(ctx, token, treeURL, &tree); err != nil {
		slog.Warn("firstrun: fetch source tree", "repo", owner+"/"+repoName, "error", err)
		return result, gaps, true // not a sweep-reclaim, just an error
	}

	// scannableExts mirrors extToLang in internal/scanner/scanner.go.
	scannableExts := map[string]bool{".go": true, ".py": true, ".js": true, ".mjs": true, ".cjs": true}
	// unsupportedLangExts: source extensions TASS recognises but cannot parse yet.
	unsupportedLangExts := map[string]string{".ts": "TypeScript"}
	fetched := 0
	sinceLastBump := 0

	for _, entry := range tree.Tree {
		if entry.Type != "blob" {
			continue
		}
		ext := filepath.Ext(entry.Path)
		if lang, unsupported := unsupportedLangExts[ext]; unsupported {
			gaps = append(gaps, contracts.CoverageGap{
				Path:   entry.Path,
				Ref:    sha,
				Reason: "unsupported language: " + lang,
				Kind:   contracts.GapNotScanned,
			})
			continue
		}
		if !scannableExts[ext] {
			continue
		}
		if fetched >= maxBaselineFiles {
			gaps = append(gaps, contracts.CoverageGap{
				Path:   entry.Path,
				Ref:    sha,
				Reason: "source file not fetched (baseline cap 500; selection: first by path order)",
				Kind:   contracts.GapNotScanned,
			})
			continue
		}
		content, err := p.app.FetchFileContent(ctx, token, owner, repoName, entry.Path, sha)
		if errors.Is(err, errs.ErrObjectNotFound) || content == nil {
			continue
		}
		if err != nil {
			slog.Warn("firstrun: fetch source file", "repo", owner+"/"+repoName, "file", entry.Path, "error", err)
			continue
		}
		result[entry.Path] = content
		fetched++
		sinceLastBump++

		if sinceLastBump >= progressBatchSize {
			alive, err := p.store.BumpBaselineProgress(ctx, scanID)
			if err != nil {
				slog.Warn("firstrun: bump progress", "repo", owner+"/"+repoName, "error", err)
			}
			if !alive {
				slog.Info("firstrun: baseline reclaimed by sweep, self-terminating", "repo", owner+"/"+repoName)
				return nil, nil, false
			}
			sinceLastBump = 0
		}
	}

	slog.Info("firstrun: collected source files", "repo", owner+"/"+repoName, "count", fetched, "gaps", len(gaps))
	return result, gaps, true
}

type repoMeta struct {
	defaultBranch string
	headSHA       string
}

func (p *FirstRunPipeline) fetchRepoMeta(ctx context.Context, token, owner, repo string) (repoMeta, error) {
	url := fmt.Sprintf("%s/repos/%s/%s", p.app.base(), owner, repo)
	var info struct {
		DefaultBranch string `json:"default_branch"`
	}
	if err := p.app.apiGet(ctx, token, url, &info); err != nil {
		return repoMeta{}, err
	}

	branchURL := fmt.Sprintf("%s/repos/%s/%s/branches/%s", p.app.base(), owner, repo, info.DefaultBranch)
	var branchInfo struct {
		Commit struct {
			SHA string `json:"sha"`
		} `json:"commit"`
	}
	if err := p.app.apiGet(ctx, token, branchURL, &branchInfo); err != nil {
		return repoMeta{}, err
	}
	return repoMeta{defaultBranch: info.DefaultBranch, headSHA: branchInfo.Commit.SHA}, nil
}

func (p *FirstRunPipeline) collectDepFiles(ctx context.Context, token, owner, repoName, branch string) map[string][]byte {
	result := make(map[string][]byte)
	for name := range depFilenames {
		fi, err := p.app.FetchFile(ctx, token, owner, repoName, name, branch)
		if errors.Is(err, errs.ErrObjectNotFound) || fi == nil {
			continue // file doesn't exist in this repo — expected
		}
		if err != nil {
			slog.Warn("firstrun: fetch dep file", "repo", owner+"/"+repoName, "file", name, "error", err)
			continue
		}
		result[name] = fi.Content
	}
	return result
}

func (p *FirstRunPipeline) upsertRepo(ctx context.Context, installationID int64, repo InstallationRepo, meta repoMeta) {
	r := storage.Repository{
		ID:             repo.ID,
		InstallationID: installationID,
		FullName:       repo.FullName,
		DefaultBranch:  meta.defaultBranch,
	}
	if err := p.store.UpsertRepository(ctx, r); err != nil {
		slog.Error("firstrun: upsert repo", "repo", repo.FullName, "error", err)
	}
}

// CreateBranch creates a new branch from the given commit SHA.
// Silently succeeds if the branch already exists.
func (a *App) CreateBranch(ctx context.Context, token, owner, repo, branch, sha string) error {
	url := fmt.Sprintf("%s/repos/%s/%s/git/refs", a.base(), owner, repo)
	payload := map[string]string{
		"ref": "refs/heads/" + branch,
		"sha": sha,
	}
	_, err := a.apiPost(ctx, token, url, payload)
	if err != nil {
		if strings.Contains(err.Error(), "422") || strings.Contains(err.Error(), "already exists") {
			return nil // branch already exists — fine
		}
		return fmt.Errorf("create branch %s: %w", branch, err)
	}
	return nil
}

// CreateSetupPR opens the initial manifest setup PR.
func (a *App) CreateSetupPR(ctx context.Context, token, owner, repo, head, base string, caps []contracts.Capability, dashboardURL string) (string, error) {
	url := fmt.Sprintf("%s/repos/%s/%s/pulls", a.base(), owner, repo)

	capCount := len(caps)

	// Build per-category summary table.
	type catEntry struct{ key, label string }
	catOrder := []catEntry{
		{"external_dependency", "External Dependencies"},
		{"external_api", "External API"},
		{"network_access", "Network Access"},
		{"database_operation", "Database Operations"},
		{"filesystem_operation", "Filesystem Operations"},
		{"privilege_pattern", "Privilege Patterns"},
		{"llm_execution", "LLM Execution"},
	}
	counts := map[string]int{}
	for _, c := range caps {
		counts[string(c.Category)]++
	}
	var table strings.Builder
	table.WriteString("| Category | Count |\n|---|---|\n")
	for _, cat := range catOrder {
		if n := counts[cat.key]; n > 0 {
			table.WriteString(fmt.Sprintf("| %s | %d |\n", cat.label, n))
		}
	}

	body := fmt.Sprintf(`This PR adds your **Behavioral SBOM** — a machine-readable manifest of every capability your codebase exercises: external dependencies, HTTP calls, database access, and filesystem operations.

TASS detected **%d %s** on your default branch. They are pre-approved as your baseline. Only *new* capabilities introduced by future PRs will require explicit review.

### Detected capabilities

%s
### What to do

1. Glance at `+"`tass.manifest.yaml`"+` — does it look right?
2. **Merge this PR** to activate TASS on all future pull requests.

Once merged, any PR that introduces a new capability will surface a TASS review request with **Confirm / Revert** buttons.

[Review your full capability graph →](%s)

<!-- tass-setup-pr -->`,
		capCount, pluralWord(capCount, "capability", "capabilities"),
		table.String(),
		dashboardURL)

	payload := map[string]string{
		"title": "chore: add initial TASS behavioral manifest",
		"head":  head,
		"base":  base,
		"body":  body,
	}

	respBody, err := a.apiPost(ctx, token, url, payload)
	if err != nil {
		return "", fmt.Errorf("create setup PR: %w", err)
	}
	var result struct {
		HTMLURL string `json:"html_url"`
	}
	if err := json.Unmarshal(respBody, &result); err != nil {
		return "", fmt.Errorf("parse PR response: %w", err)
	}
	return result.HTMLURL, nil
}

func pluralWord(n int, singular, plural string) string {
	if n == 1 {
		return singular
	}
	return plural
}
