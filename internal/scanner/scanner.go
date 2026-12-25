// Package scanner provides the capability detection engine:
// Layer 0 (dependency file diffing) and Layer 1 (Tree-sitter AST queries).
package scanner

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/tass-security/tass/pkg/contracts"
	"github.com/tass-security/tass/pkg/errs"
	"github.com/tass-security/tass/pkg/tassignore"
)

// ErrObjectNotFound re-exports errs.ErrObjectNotFound for callers that import
// only this package. The canonical definition lives in pkg/errs so the same
// sentinel serves both git subprocess and GitHub Contents API paths.
var ErrObjectNotFound = errs.ErrObjectNotFound

// skipDirs is the set of directory names to skip during repo walks.
// These directories contain generated, vendored, or non-project code.
var skipDirs = map[string]bool{
	".git":        true,
	"vendor":      true,
	"node_modules": true,
	"__pycache__": true,
	".venv":       true,
	"venv":        true,
	"dist":        true,
	"build":       true,
	".cache":      true,
}

// extToLang maps source file extensions to tree-sitter language identifiers.
var extToLang = map[string]string{
	".go":  "go",
	".py":  "python",
	".js":  "javascript",
	".mjs": "javascript",
	".cjs": "javascript",
}

// Scanner is the unified detection engine. It combines Layer 0 (dependency
// file diffing) and Layer 1 (Tree-sitter AST queries) into a single pipeline
// that produces a CapabilitySet.
type Scanner struct {
	registry   map[string]DepParser // dep filename → parser
	astScanner *ASTScanner          // nil = Layer 1 disabled
}

// New creates a Scanner. Pass nil for astScanner to run Layer 0 only.
func New(registry map[string]DepParser, astScanner *ASTScanner) *Scanner {
	return &Scanner{
		registry:   registry,
		astScanner: astScanner,
	}
}

// RulesHash returns the 16-char hex hash of the loaded rule content, or ""
// if no AST scanner is set (Layer 1 disabled). Used as a cache key (J-1/D-26).
func (s *Scanner) RulesHash() string {
	if s.astScanner == nil {
		return ""
	}
	return s.astScanner.RulesHash
}

// ScanBaseCapIDs scans a single file's bytes at the base branch and returns
// the capability IDs found by the AST scanner. Used by the pipeline to populate
// the base cap cache (J-1) for files that were not in the cache.
// Returns nil if Layer 1 is disabled or no caps are found.
func (s *Scanner) ScanBaseCapIDs(content []byte, path string) []string {
	if s.astScanner == nil || content == nil {
		return nil
	}
	lang, ok := extToLang[strings.ToLower(filepath.Ext(path))]
	if !ok {
		return nil
	}
	caps, err := s.astScanner.ScanBytes(content, path, lang)
	if err != nil {
		return nil
	}
	ids := make([]string, 0, len(caps))
	for _, c := range caps {
		ids = append(ids, c.ID)
	}
	return ids
}

// ScanRepo performs a full scan of a local repository: all dependency files
// (Layer 0) and all source files (Layer 1). Used by `tass init` and dogfooding.
func (s *Scanner) ScanRepo(repoRoot string) (*contracts.CapabilitySet, error) {
	ignore, err := tassignore.Load(repoRoot)
	if err != nil {
		slog.Warn("scanner.ScanRepo: load .tassignore failed, continuing without it", "err", err)
		ignore = tassignore.LoadBytes(nil)
	}

	// byID maps capability ID → index in caps for cross-file location merging.
	byID := make(map[string]int)
	var caps []contracts.Capability

	// --- Layer 0: dependency files ---
	l0caps, err := s.scanRepoDeps(repoRoot)
	if err != nil {
		return nil, fmt.Errorf("scanner.ScanRepo: layer0: %w", err)
	}
	for _, c := range l0caps {
		if ignore.ShouldIgnore(c.Location.File) {
			continue
		}
		initLocations(&c)
		byID[c.ID] = len(caps)
		caps = append(caps, c)
	}

	// --- Layer 1: AST scan ---
	if s.astScanner != nil {
		l1caps, err := s.scanRepoAST(repoRoot, ignore)
		if err != nil {
			return nil, fmt.Errorf("scanner.ScanRepo: layer1: %w", err)
		}
		for _, c := range l1caps {
			if idx, dup := byID[c.ID]; dup {
				// Layer 0 wins; for Layer 1 duplicates, merge the additional location.
				caps[idx].Locations = appendLocation(caps[idx].Locations, c.Location)
			} else {
				initLocations(&c)
				byID[c.ID] = len(caps)
				caps = append(caps, c)
			}
		}
	}

	return &contracts.CapabilitySet{
		RepoRoot:     repoRoot,
		ScanTime:     time.Now().UTC(),
		Capabilities: caps,
	}, nil
}

// ScanDiff performs a diff scan: only capabilities introduced by the changes
// between baseBranch and HEAD. Used by `tass scan` for local development.
//
// It uses git to enumerate changed files and fetch base-branch content.
// Arguments are passed as separate exec.Command args — no shell injection risk.
//
// In production (Phase 3), ScanRemote replaces this for webhook-triggered scans.
func (s *Scanner) ScanDiff(repoRoot, baseBranch string) (*contracts.CapabilitySet, error) {
	ignore, err := tassignore.Load(repoRoot)
	if err != nil {
		slog.Warn("scanner.ScanDiff: load .tassignore failed, continuing without it", "err", err)
		ignore = tassignore.LoadBytes(nil)
	}

	changedFiles, err := gitChangedFiles(repoRoot, baseBranch)
	if err != nil {
		return nil, fmt.Errorf("scanner.ScanDiff: %w", err)
	}

	if len(changedFiles) == 0 {
		slog.Info("scanner.ScanDiff: no changed files", "base", baseBranch)
		return &contracts.CapabilitySet{
			RepoRoot:     repoRoot,
			ScanTime:     time.Now().UTC(),
			Capabilities: nil,
		}, nil
	}

	// Validate the base ref once before any per-file fetches. A bad ref is an
	// operational error — abort so the caller sees a real error rather than a
	// silently empty base set that turns everything into a false novel finding.
	if err := validateRef(repoRoot, baseBranch); err != nil {
		return nil, fmt.Errorf("scanner.ScanDiff: %w", err)
	}

	// byID maps capability ID → index in caps for cross-file location merging.
	byID := make(map[string]int)
	var caps []contracts.Capability

	// --- Layer 0: diff changed dependency files ---
	for _, relFile := range changedFiles {
		if ignore.ShouldIgnore(relFile) {
			slog.Debug("scanner.ScanDiff: skipped by .tassignore", "file", relFile)
			continue
		}
		filename := filepath.Base(relFile)
		parser, ok := s.registry[filename]
		if !ok {
			continue
		}

		baseContent, err := gitShowFile(repoRoot, baseBranch, relFile)
		if err != nil {
			if errors.Is(err, errs.ErrObjectNotFound) {
				// Normal path for files added in this PR — no base content to diff against.
				slog.Debug("scanner.ScanDiff: file absent at base ref (new file)", "file", relFile)
			} else {
				slog.Warn("scanner.ScanDiff: git error fetching base content, treating as new file",
					"file", relFile, "err", err)
			}
			baseContent = nil
		}

		prContent, err := os.ReadFile(filepath.Join(repoRoot, relFile))
		if err != nil {
			slog.Warn("scanner.ScanDiff: could not read PR file, skipping",
				"file", relFile, "err", err)
			continue
		}

		added, _, err := DiffDependencies(baseContent, prContent, parser)
		if err != nil {
			slog.Warn("scanner.ScanDiff: dep diff failed, skipping",
				"file", relFile, "err", err)
			continue
		}

		for _, c := range added {
			c.Location.File = relFile
			if idx, dup := byID[c.ID]; dup {
				caps[idx].Locations = appendLocation(caps[idx].Locations, c.Location)
			} else {
				initLocations(&c)
				byID[c.ID] = len(caps)
				caps = append(caps, c)
			}
		}
	}

	// --- Layer 1: AST scan changed source files (with AP-1 base subtraction) ---
	if s.astScanner != nil {
		for _, relFile := range changedFiles {
			if ignore.ShouldIgnore(relFile) {
				continue
			}
			lang, ok := extToLang[strings.ToLower(filepath.Ext(relFile))]
			if !ok {
				continue
			}

			content, err := os.ReadFile(filepath.Join(repoRoot, relFile))
			if err != nil {
				slog.Warn("scanner.ScanDiff: could not read source file, skipping",
					"file", relFile, "err", err)
				continue
			}

			headCaps, err := s.astScanner.ScanBytes(content, relFile, lang)
			if err != nil {
				slog.Warn("scanner.ScanDiff: AST scan failed, skipping",
					"file", relFile, "err", err)
				continue
			}

			// AP-1: subtract pre-existing caps from the base version of this file.
			var baseCapIDs map[string]struct{}
			baseContent, baseErr := gitShowFile(repoRoot, baseBranch, relFile)
			if baseErr == nil && baseContent != nil {
				baseCaps, scanErr := s.astScanner.ScanBytes(baseContent, relFile, lang)
				if scanErr == nil {
					baseCapIDs = make(map[string]struct{}, len(baseCaps))
					for _, bc := range baseCaps {
						baseCapIDs[bc.ID] = struct{}{}
					}
				}
			} else if baseErr != nil && !errors.Is(baseErr, errs.ErrObjectNotFound) {
				slog.Warn("scanner.ScanDiff: base AST fetch failed, treating all caps as novel",
					"file", relFile, "err", baseErr)
			}

			for _, c := range headCaps {
				if baseCapIDs != nil {
					if _, preExisting := baseCapIDs[c.ID]; preExisting {
						continue
					}
				}
				if idx, dup := byID[c.ID]; dup {
					caps[idx].Locations = appendLocation(caps[idx].Locations, c.Location)
				} else {
					initLocations(&c)
					byID[c.ID] = len(caps)
					caps = append(caps, c)
				}
			}
		}
	}

	return &contracts.CapabilitySet{
		RepoRoot:     repoRoot,
		ScanTime:     time.Now().UTC(),
		Capabilities: caps,
	}, nil
}

// ScanRemote scans files provided as raw bytes — the primary path for Phase 3
// webhook-triggered scans where files are fetched from the GitHub API.
//
// headFiles: map of repo-relative path → current file content (changed files only).
//   Includes both dependency files and source files.
// baseDeps: map of dep file path → base branch content (nil value = new file in PR).
//
// Because DepParser and ASTScanner both operate on []byte, this implementation
// requires no filesystem access. Source code is processed in memory only and
// never written to disk or stored — only the resulting CapabilitySet is kept.
// ScanRemote scans files provided as raw bytes — the primary path for Phase 3
// webhook-triggered scans where files are fetched from the GitHub API.
//
// headFiles: map of repo-relative path → current file content (changed files only).
// baseDeps: map of dep file path → base branch content (nil value = new file in PR).
// ignoreContent: optional raw bytes of a .tassignore file fetched from the repo root.
//
// Because DepParser and ASTScanner both operate on []byte, this implementation
// requires no filesystem access. Source code is processed in memory only and
// never written to disk or stored — only the resulting CapabilitySet is kept.
// ScanRemote scans a remote PR.
// headFiles: all changed files (dep + source) at the PR head.
// baseDeps: base-branch content for dep files (nil entry = new file).
// baseSources: base-branch content for source files (nil entry = new file, nil map = skip subtraction).
// baseCapIDsOverride: pre-computed base cap ID sets from cache (J-1). When a file path is present
// here, its cap IDs are used directly instead of scanning baseSources[path].
// ignoreContent: optional .tassignore file bytes.
func (s *Scanner) ScanRemote(headFiles, baseDeps, baseSources map[string][]byte, baseCapIDsOverride map[string][]string, ignoreContent ...[]byte) (*contracts.CapabilitySet, error) {
	var ignore *tassignore.Matcher
	if len(ignoreContent) > 0 && ignoreContent[0] != nil {
		ignore = tassignore.LoadBytes(ignoreContent[0])
	} else {
		ignore = tassignore.LoadBytes(nil)
	}

	// byID maps capability ID → index in caps for cross-file location merging.
	byID := make(map[string]int)
	var caps []contracts.Capability

	// byIDHead maps capability ID → index in allHeadCaps for CRS deduplication.
	// allHeadCaps accumulates every cap at head BEFORE base-subtraction (T-4b / CRS).
	byIDHead := make(map[string]int)
	var allHeadCaps []contracts.Capability

	// --- Layer 0: dependency file diffing ---
	for path, headContent := range headFiles {
		if ignore.ShouldIgnore(path) {
			slog.Debug("scanner.ScanRemote: skipped by .tassignore", "file", path)
			continue
		}
		filename := filepath.Base(path)
		parser, ok := s.registry[filename]
		if !ok {
			continue
		}

		baseContent := baseDeps[path] // nil = file is new in this PR

		added, _, err := DiffDependencies(baseContent, headContent, parser)
		if err != nil {
			slog.Warn("scanner.ScanRemote: dep diff failed, skipping",
				"file", path, "err", err)
			continue
		}

		for _, c := range added {
			c.Location.File = path
			if idx, dup := byID[c.ID]; dup {
				caps[idx].Locations = appendLocation(caps[idx].Locations, c.Location)
			} else {
				initLocations(&c)
				byID[c.ID] = len(caps)
				caps = append(caps, c)
			}
		}

		// T-4b: also capture all head capabilities for the dep file (not just the diff).
		// Re-parse head to get the full set, independent of base.
		if headContent != nil {
			allHeadDepCaps, parseErr := parser.ParseBytes(headContent)
			if parseErr == nil {
				for _, c := range allHeadDepCaps {
					c.Location.File = path
					if idx, dup := byIDHead[c.ID]; dup {
						allHeadCaps[idx].Locations = appendLocation(allHeadCaps[idx].Locations, c.Location)
					} else {
						initLocations(&c)
						byIDHead[c.ID] = len(allHeadCaps)
						allHeadCaps = append(allHeadCaps, c)
					}
				}
			}
		}
	}

	// --- Layer 1: AST scan source files ---
	if s.astScanner != nil {
		for path, content := range headFiles {
			if ignore.ShouldIgnore(path) {
				continue
			}
			ext := strings.ToLower(filepath.Ext(path))
			lang, ok := extToLang[ext]
			if !ok {
				continue
			}

			headCaps, err := s.astScanner.ScanBytes(content, path, lang)
			if err != nil {
				slog.Warn("scanner.ScanRemote: AST scan failed, skipping",
					"file", path, "err", err)
				continue
			}

			// T-4b: add all head caps to allHeadCaps BEFORE base-subtraction.
			for _, c := range headCaps {
				if idx, dup := byIDHead[c.ID]; dup {
					allHeadCaps[idx].Locations = appendLocation(allHeadCaps[idx].Locations, c.Location)
				} else {
					initLocations(&c)
					byIDHead[c.ID] = len(allHeadCaps)
					allHeadCaps = append(allHeadCaps, c)
				}
			}

			// AP-1: subtract pre-existing caps from the base version of this file.
			// Check cache first (J-1); fall back to scanning baseSources content.
			var baseCapIDs map[string]struct{}
			if cachedIDs, ok2 := baseCapIDsOverride[path]; ok2 {
				// Cache hit — use pre-computed IDs directly, skip AST scan of base.
				baseCapIDs = make(map[string]struct{}, len(cachedIDs))
				for _, id := range cachedIDs {
					baseCapIDs[id] = struct{}{}
				}
			} else if baseSources != nil {
				baseContent, hasBase := baseSources[path]
				if hasBase && baseContent != nil {
					baseCaps, baseErr := s.astScanner.ScanBytes(baseContent, path, lang)
					if baseErr == nil {
						baseCapIDs = make(map[string]struct{}, len(baseCaps))
						for _, bc := range baseCaps {
							baseCapIDs[bc.ID] = struct{}{}
						}
					} else {
						slog.Warn("scanner.ScanRemote: base AST scan failed, treating all as novel",
							"file", path, "err", baseErr)
					}
				}
			}

			for _, c := range headCaps {
				if baseCapIDs != nil {
					if _, preExisting := baseCapIDs[c.ID]; preExisting {
						continue // not novel — existed in base
					}
				}
				if idx, dup := byID[c.ID]; dup {
					caps[idx].Locations = appendLocation(caps[idx].Locations, c.Location)
				} else {
					initLocations(&c)
					byID[c.ID] = len(caps)
					caps = append(caps, c)
				}
			}
		}
	}

	return &contracts.CapabilitySet{
		ScanTime:            time.Now().UTC(),
		Capabilities:        caps,
		AllHeadCapabilities: allHeadCaps,
	}, nil
}

// --- internal helpers ---

// scanRepoDeps walks repoRoot and parses all known dependency files (Layer 0).
func (s *Scanner) scanRepoDeps(repoRoot string) ([]contracts.Capability, error) {
	var caps []contracts.Capability
	seen := make(map[string]struct{})

	for filename, parser := range s.registry {
		err := filepath.WalkDir(repoRoot, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if skipDirs[d.Name()] || (len(d.Name()) > 0 && d.Name()[0] == '.') {
					return filepath.SkipDir
				}
				return nil
			}
			if d.Name() != filename {
				return nil
			}

			fileCaps, err := scanner_parseFile(parser, path)
			if err != nil {
				slog.Warn("scanner: dep parse failed, skipping", "file", path, "err", err)
				return nil
			}

			rel := relPath(repoRoot, path)
			for _, c := range fileCaps {
				if _, dup := seen[c.ID]; !dup {
					seen[c.ID] = struct{}{}
					c.Location.File = rel
					caps = append(caps, c)
				}
			}
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("walk for %s: %w", filename, err)
		}
	}

	return caps, nil
}

// scanRepoAST walks repoRoot and AST-scans all known source files (Layer 1).
// Files matched by the ignore matcher are skipped. Cross-file duplicates are
// merged: subsequent files with the same cap ID append their location instead
// of being dropped (BP-3 fix).
func (s *Scanner) scanRepoAST(repoRoot string, ignore *tassignore.Matcher) ([]contracts.Capability, error) {
	var caps []contracts.Capability
	byID := make(map[string]int)

	err := filepath.WalkDir(repoRoot, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if skipDirs[d.Name()] || (len(d.Name()) > 0 && d.Name()[0] == '.') {
				return filepath.SkipDir
			}
			return nil
		}

		lang, ok := extToLang[strings.ToLower(filepath.Ext(path))]
		if !ok {
			return nil
		}

		rel := relPath(repoRoot, path)
		if ignore.ShouldIgnore(rel) {
			slog.Debug("scanner.scanRepoAST: skipped by .tassignore", "file", rel)
			return nil
		}

		content, err := os.ReadFile(path)
		if err != nil {
			slog.Warn("scanner: source read failed, skipping", "file", path, "err", err)
			return nil
		}

		fileCaps, err := s.astScanner.ScanBytes(content, rel, lang)
		if err != nil {
			slog.Warn("scanner: AST scan failed, skipping", "file", path, "err", err)
			return nil
		}

		for _, c := range fileCaps {
			if idx, dup := byID[c.ID]; dup {
				caps[idx].Locations = appendLocation(caps[idx].Locations, c.Location)
			} else {
				initLocations(&c)
				byID[c.ID] = len(caps)
				caps = append(caps, c)
			}
		}
		return nil
	})

	return caps, err
}

// appendLocation adds loc to the locations slice if it is not already present.
func appendLocation(locs []contracts.CodeLocation, loc contracts.CodeLocation) []contracts.CodeLocation {
	for _, existing := range locs {
		if existing.File == loc.File && existing.Line == loc.Line {
			return locs
		}
	}
	return append(locs, loc)
}

// initLocations ensures a capability has its Locations slice seeded with its
// primary Location before being stored. This is required so that subsequent
// cross-file merges via appendLocation always accumulate all call sites.
func initLocations(c *contracts.Capability) {
	if len(c.Locations) == 0 && (c.Location.File != "" || c.Location.Line != 0) {
		c.Locations = []contracts.CodeLocation{c.Location}
	}
}

// gitChangedFiles returns the list of files changed between baseBranch and HEAD
// using `git diff --name-only baseBranch...HEAD`. Paths are repo-relative.
func gitChangedFiles(repoRoot, baseBranch string) ([]string, error) {
	cmd := exec.Command("git", "-C", repoRoot, "diff", "--name-only",
		baseBranch+"...HEAD")
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git diff: %w", err)
	}

	var files []string
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			files = append(files, line)
		}
	}
	return files, nil
}

// validateRef verifies that ref names a reachable commit object in repoRoot.
// Call once per scan before any gitShowFile calls. If this returns a non-nil
// error the ref is operationally bad (bad object name, non-commit, git not
// available) and the scan must not proceed.
func validateRef(repoRoot, ref string) error {
	cmd := exec.Command("git", "-C", repoRoot, "cat-file", "-e", ref+"^{commit}")
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "LC_ALL=C")
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("invalid git ref %q: %w", ref, err)
	}
	return nil
}

// gitShowFile fetches a file's content at a given ref using `git show ref:path`.
//
// The caller MUST have validated ref with validateRef before calling this function.
// After validation, a git exit (exec.ExitError) means the path does not exist at
// the ref → ErrObjectNotFound. Any other error type (fork/exec failure, context
// cancellation, corrupt pack) is propagated unwrapped — it is NOT ErrObjectNotFound.
//
// T-2 note: if this function is ever called with a HEAD-equivalent ref in addition
// to the base ref, that ref must also be validated with validateRef beforehand.
func gitShowFile(repoRoot, ref, relPath string) ([]byte, error) {
	cmd := exec.Command("git", "-C", repoRoot, "show", ref+":"+relPath)
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "LC_ALL=C")
	out, err := cmd.Output()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return nil, errs.ErrObjectNotFound
		}
		return nil, err
	}
	return out, nil
}

// scanner_parseFile is a package-internal wrapper around ParseFile to avoid
// a name collision with the exported ParseFile in depparser.go.
func scanner_parseFile(p DepParser, path string) ([]contracts.Capability, error) {
	return ParseFile(p, path)
}

// relPath returns path relative to base, or path unchanged if that fails.
func relPath(base, path string) string {
	rel, err := filepath.Rel(base, path)
	if err != nil {
		return path
	}
	return rel
}
