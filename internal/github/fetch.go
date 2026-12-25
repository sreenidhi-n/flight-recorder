package github

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"

	"github.com/tass-security/tass/pkg/contracts"
	"github.com/tass-security/tass/pkg/errs"
)

// FileInfo holds raw file content and its blob SHA (needed for PUT to update).
type FileInfo struct {
	Content []byte
	SHA     string // blob SHA — required by GitHub API when updating an existing file
}

// PRFile is one entry from GET /repos/{owner}/{repo}/pulls/{pr}/files.
type PRFile struct {
	Filename         string `json:"filename"`
	Status           string `json:"status"`            // "added", "modified", "removed", "renamed"
	PreviousFilename string `json:"previous_filename"` // non-empty when Status=="renamed"
}

// FetchChangedFiles returns the list of files changed in a PR.
// Uses GET /repos/{owner}/{repo}/pulls/{pr}/files (paginates up to 300 files).
func (a *App) FetchChangedFiles(ctx context.Context, token, owner, repo string, prNumber int) ([]PRFile, error) {
	var all []PRFile
	page := 1
	for {
		url := fmt.Sprintf("%s/repos/%s/%s/pulls/%d/files?per_page=100&page=%d",
			a.base(), owner, repo, prNumber, page)

		var batch []PRFile
		if err := a.apiGet(ctx, token, url, &batch); err != nil {
			return nil, fmt.Errorf("fetch changed files page %d: %w", page, err)
		}
		all = append(all, batch...)
		if len(batch) < 100 {
			break // last page
		}
		page++
		if page > 3 { // cap at 300 files — enough for any PR TASS cares about
			break
		}
	}
	return all, nil
}

// FetchFile fetches a file's content AND its blob SHA from the GitHub API.
// The SHA is required when committing an update to an existing file.
// Returns (nil, errs.ErrObjectNotFound) if the file does not exist at that ref.
func (a *App) FetchFile(ctx context.Context, token, owner, repo, path, ref string) (*FileInfo, error) {
	url := fmt.Sprintf("%s/repos/%s/%s/contents/%s?ref=%s",
		a.base(), owner, repo, path, ref)

	var result struct {
		Content  string `json:"content"`
		Encoding string `json:"encoding"`
		SHA      string `json:"sha"`
		Message  string `json:"message"`
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("fetch file: build request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch file %s@%s: %w", path, ref, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return nil, errs.ErrObjectNotFound
	}

	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch file %s@%s: status %d: %s", path, ref, resp.StatusCode, string(body))
	}

	if err := json.Unmarshal(body, &result); err != nil {
		return nil, fmt.Errorf("fetch file %s: parse response: %w", path, err)
	}

	decoded, err := base64.StdEncoding.DecodeString(stripNewlines(result.Content))
	if err != nil {
		return nil, fmt.Errorf("fetch file %s: base64 decode: %w", path, err)
	}
	return &FileInfo{Content: decoded, SHA: result.SHA}, nil
}

// FetchFileContent fetches a single file's raw content from the GitHub API
// at the given ref (branch name or commit SHA).
// Returns (nil, errs.ErrObjectNotFound) if the file does not exist at that ref.
func (a *App) FetchFileContent(ctx context.Context, token, owner, repo, path, ref string) ([]byte, error) {
	url := fmt.Sprintf("%s/repos/%s/%s/contents/%s?ref=%s",
		a.base(), owner, repo, path, ref)

	var result struct {
		Content  string `json:"content"`  // base64-encoded, with newlines
		Encoding string `json:"encoding"` // "base64"
		Message  string `json:"message"`  // set on 404
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("fetch file content: build request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch file content %s@%s: %w", path, ref, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return nil, errs.ErrObjectNotFound
	}

	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch file content %s@%s: status %d: %s",
			path, ref, resp.StatusCode, string(body))
	}

	if err := json.Unmarshal(body, &result); err != nil {
		return nil, fmt.Errorf("fetch file content %s: parse response: %w", path, err)
	}

	// GitHub returns content as base64 with embedded newlines — strip them before decoding.
	decoded, err := base64.StdEncoding.DecodeString(stripNewlines(result.Content))
	if err != nil {
		return nil, fmt.Errorf("fetch file content %s: base64 decode: %w", path, err)
	}
	return decoded, nil
}

// FetchDepFiles fetches all known dependency files from the PR head AND base commits.
// Returns:
//   - headDeps  — dep file content at head SHA (the PR's version)
//   - baseDeps  — dep file content at base SHA (nil value = new file in PR)
//   - gaps      — files that could not be fetched at head (disclosed, not fatal)
//
// Head 404 → coverage gap recorded, file excluded from scan.
// Base 404 (errs.ErrObjectNotFound) → baseDeps[path] = nil (new file in PR, correct).
// Any other error → abort with propagated error.
func (a *App) FetchDepFiles(
	ctx context.Context,
	token, owner, repo, headSHA, baseSHA string,
	changedFiles []PRFile,
	depFilenames map[string]struct{},
) (headDeps, baseDeps map[string][]byte, gaps []contracts.CoverageGap, err error) {
	headDeps = make(map[string][]byte)
	baseDeps = make(map[string][]byte)

	for _, f := range changedFiles {
		if f.Status == "removed" {
			continue
		}
		base := filepath.Base(f.Filename)
		if _, isDep := depFilenames[base]; !isDep {
			continue
		}

		// Fetch head version.
		headContent, headErr := a.FetchFileContent(ctx, token, owner, repo, f.Filename, headSHA)
		if headErr != nil {
			if errors.Is(headErr, errs.ErrObjectNotFound) {
				// Listed as changed but absent at head — disclose as a coverage gap.
				slog.Debug("fetch dep files: head dep absent, recording coverage gap", "file", f.Filename)
				gaps = append(gaps, contracts.CoverageGap{
					Path:   f.Filename,
					Ref:    headSHA,
					Reason: "dependency file not found at head SHA",
					Kind:   contracts.GapNotScanned,
				})
				continue
			}
			return nil, nil, nil, fmt.Errorf("fetch head dep %s: %w", f.Filename, headErr)
		}
		headDeps[f.Filename] = headContent

		// Fetch base version (ErrObjectNotFound = new file in PR — correct behavior).
		baseContent, baseErr := a.FetchFileContent(ctx, token, owner, repo, f.Filename, baseSHA)
		if baseErr != nil {
			if errors.Is(baseErr, errs.ErrObjectNotFound) {
				slog.Debug("fetch dep files: file absent at base (new file in PR)", "file", f.Filename)
				baseDeps[f.Filename] = nil
			} else {
				return nil, nil, nil, fmt.Errorf("fetch base dep %s: %w", f.Filename, baseErr)
			}
		} else {
			baseDeps[f.Filename] = baseContent
		}
	}

	return headDeps, baseDeps, gaps, nil
}

// FetchSourceFiles fetches the head content of all changed source files.
// Only fetches files with extensions in the provided set (e.g. {".go", ".py", ".js"}).
// Returns files and any coverage gaps (files that could not be fetched at head).
func (a *App) FetchSourceFiles(
	ctx context.Context,
	token, owner, repo, headSHA string,
	changedFiles []PRFile,
	sourceExts map[string]struct{},
) (files map[string][]byte, gaps []contracts.CoverageGap, err error) {
	files = make(map[string][]byte)

	for _, f := range changedFiles {
		if f.Status == "removed" {
			continue
		}
		ext := filepath.Ext(f.Filename)
		if _, ok := sourceExts[ext]; !ok {
			continue
		}

		content, fetchErr := a.FetchFileContent(ctx, token, owner, repo, f.Filename, headSHA)
		if fetchErr != nil {
			if errors.Is(fetchErr, errs.ErrObjectNotFound) {
				slog.Debug("fetch source files: head source absent, recording coverage gap", "file", f.Filename)
				gaps = append(gaps, contracts.CoverageGap{
					Path:   f.Filename,
					Ref:    headSHA,
					Reason: "source file not found at head SHA",
					Kind:   contracts.GapNotScanned,
				})
				continue
			}
			return nil, nil, fmt.Errorf("fetch source file %s: %w", f.Filename, fetchErr)
		}
		files[f.Filename] = content
	}

	return files, gaps, nil
}

// FetchBaseSourceFiles fetches the base-branch content for each source file
// that was successfully retrieved at head. Called after FetchSourceFiles.
//
// For renamed files (Status=="renamed"), the base is fetched at PreviousFilename
// and keyed by Filename (new name) in the result map.
//
// If a file's extension changes between base and head (e.g. .py→.go), base content
// is intentionally omitted and a GapNotCompared gap is recorded — the AST ID
// namespaces differ, so subtraction would silently no-op.
//
// Base 404 handling (K-1 / stale-SHA guard):
//   Status=="added"    + base 404 → expected; nil entry, CACHEABLE as empty set.
//   Status!="added"    + base 404 → contradiction (GitHub says file existed and
//                                   changed; SHA-based fetch says it never existed).
//                                   Records GapNotCompared; NOT cacheable.
//                                   Caller counts these for the D-25 stale-SHA threshold.
//
// Other fetch errors → GapNotCompared; not cached.
func (a *App) FetchBaseSourceFiles(
	ctx context.Context,
	token, owner, repo, baseSHA string,
	changedFiles []PRFile,
	headSources map[string][]byte,
	sourceExts map[string]struct{},
) (baseSources map[string][]byte, gaps []contracts.CoverageGap) {
	baseSources = make(map[string][]byte, len(headSources))

	for _, f := range changedFiles {
		if f.Status == "removed" {
			continue
		}
		if _, fetched := headSources[f.Filename]; !fetched {
			continue // head fetch failed — already a GapNotScanned; skip base
		}

		headExt := filepath.Ext(f.Filename)
		basePath := f.Filename
		if f.Status == "renamed" && f.PreviousFilename != "" {
			basePath = f.PreviousFilename
		}
		baseExt := filepath.Ext(basePath)

		// Extension change → ID namespaces differ; record as not_compared.
		if !strings.EqualFold(headExt, baseExt) {
			gaps = append(gaps, contracts.CoverageGap{
				Path:   f.Filename,
				Ref:    baseSHA,
				Reason: fmt.Sprintf("extension changed (%s→%s): base comparison skipped", baseExt, headExt),
				Kind:   contracts.GapNotCompared,
			})
			baseSources[f.Filename] = nil
			continue
		}

		// File is new — no base content; nil entry is authoritative (CACHEABLE).
		if f.Status == "added" {
			baseSources[f.Filename] = nil
			continue
		}

		content, fetchErr := a.FetchFileContent(ctx, token, owner, repo, basePath, baseSHA)
		if fetchErr != nil {
			if errors.Is(fetchErr, errs.ErrObjectNotFound) {
				// K-1: modified/renamed file absent at base = stale or invalid SHA.
				// This is a contradiction: GitHub says the file existed before this PR.
				// Do NOT treat as new file; do NOT cache empty set (state is unknown).
				// Record GapStaleSHA so the threshold counter distinguishes this from
				// normal not_compared gaps and can fire the stale-SHA conclusion.
				slog.Warn("fetch base sources: modified file absent at base (possible stale SHA)",
					"file", f.Filename, "status", f.Status, "base_path", basePath)
				gaps = append(gaps, contracts.CoverageGap{
					Path:   f.Filename,
					Ref:    baseSHA,
					Reason: fmt.Sprintf("modified file not found at base SHA (status=%s): possible stale base SHA", f.Status),
					Kind:   contracts.GapStaleSHA,
				})
				baseSources[f.Filename] = nil
			} else {
				slog.Warn("fetch base sources: base fetch failed, treating all caps as novel",
					"file", f.Filename, "err", fetchErr)
				gaps = append(gaps, contracts.CoverageGap{
					Path:   f.Filename,
					Ref:    baseSHA,
					Reason: fmt.Sprintf("base source fetch error: %v", fetchErr),
					Kind:   contracts.GapNotCompared,
				})
				baseSources[f.Filename] = nil
			}
			continue
		}
		baseSources[f.Filename] = content
	}

	return baseSources, gaps
}

// apiGet is a helper for authenticated GET requests that decode JSON into dest.
func (a *App) apiGet(ctx context.Context, token, url string, dest any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("GET %s: %w", url, err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: status %d: %s", url, resp.StatusCode, string(body))
	}
	return json.Unmarshal(body, dest)
}

func stripNewlines(s string) string {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != '\n' && s[i] != '\r' {
			out = append(out, s[i])
		}
	}
	return string(out)
}
