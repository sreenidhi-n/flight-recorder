package github_test

// Tests for K-1: stale base SHA detection in FetchBaseSourceFiles.
//
// The core invariant: a file GitHub marks as "modified" that returns 404 at
// the base SHA is a contradiction — it cannot be a new file AND be modified.
// This signals a stale or invalid base SHA. Such files must:
//   (a) record a GapStaleSHA gap (not GapNotCompared or treated as new file)
//   (b) NOT be cached as empty set (the base state is unknown, not absent)
//
// A "added" file that 404s at base IS expected — its nil entry IS cacheable
// as an empty set on the second push to the same base SHA.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	gh "github.com/tass-security/tass/internal/github"
	"github.com/tass-security/tass/pkg/contracts"
)

// serve404ForRef returns an httptest.Server that always 404s for requests with
// ?ref=baseSHA and 200s with encoded content for any other ref.
// FetchBaseSourceFiles only fetches from baseSHA, so this simulates a stale SHA.
func serve404ForRef(t *testing.T, baseSHA string, content []byte) *httptest.Server {
	t.Helper()
	encoded := base64.StdEncoding.EncodeToString(content)
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("ref") == baseSHA {
			w.WriteHeader(http.StatusNotFound)
			json.NewEncoder(w).Encode(map[string]string{"message": "Not Found"})
		} else {
			body, _ := json.Marshal(map[string]string{
				"content": encoded, "encoding": "base64", "sha": "abc",
			})
			w.Write(body)
		}
	}))
}

// TestFetchBaseSourceFiles_ModifiedFile_404_IsGapStaleSHA verifies that when a
// modified file returns 404 at the base SHA, the result is:
//   - baseSources[path] == nil (subtraction skipped → all head caps novel)
//   - gaps contains exactly one GapStaleSHA entry for that path
//   - the gap is NOT GapNotCompared (caller must distinguish the failure modes)
func TestFetchBaseSourceFiles_ModifiedFile_404_IsGapStaleSHA(t *testing.T) {
	headContent := []byte("package client\nimport \"net/http\"\nfunc f() { http.Get(\"x\") }\n")
	const baseSHA = "BASE_SHA"

	srv := serve404ForRef(t, baseSHA, headContent)
	defer srv.Close()

	app := gh.NewAppWithBase(42, srv.URL)

	changedFiles := []gh.PRFile{
		{Filename: "pkg/client.go", Status: "modified"},
	}
	headSources := map[string][]byte{"pkg/client.go": headContent}
	sourceExts := map[string]struct{}{".go": {}}

	baseSources, gaps := app.FetchBaseSourceFiles(context.Background(),
		"tok", "owner", "repo", baseSHA, changedFiles, headSources, sourceExts)

	// nil content — subtraction will be skipped, all head caps novel (conservative).
	if content, ok := baseSources["pkg/client.go"]; !ok {
		t.Error("expected nil entry for pkg/client.go in baseSources")
	} else if content != nil {
		t.Errorf("expected nil content for stale-SHA file, got %d bytes", len(content))
	}

	// Exactly one GapStaleSHA.
	var staleSHAGaps []contracts.CoverageGap
	for _, g := range gaps {
		if g.Kind == contracts.GapStaleSHA {
			staleSHAGaps = append(staleSHAGaps, g)
		}
	}
	if len(staleSHAGaps) != 1 {
		t.Errorf("expected 1 GapStaleSHA, got %d total gaps: %v", len(gaps), gaps)
	}
	if len(staleSHAGaps) == 1 && staleSHAGaps[0].Path != "pkg/client.go" {
		t.Errorf("GapStaleSHA path: got %q, want pkg/client.go", staleSHAGaps[0].Path)
	}

	// Must NOT be recorded as GapNotCompared.
	for _, g := range gaps {
		if g.Path == "pkg/client.go" && g.Kind == contracts.GapNotCompared {
			t.Error("modified-file-404 must be GapStaleSHA, not GapNotCompared")
		}
	}
}

// TestFetchBaseSourceFiles_AddedFile_404_IsNotStaleSHA verifies that when an
// "added" file would 404 at base (expected — it's new), the result is:
//   - baseSources[path] == nil (new file, all caps novel — correct)
//   - no GapStaleSHA or GapNotCompared recorded (entry is cacheable as empty set)
//
// FetchBaseSourceFiles short-circuits before any HTTP call for Status=="added".
func TestFetchBaseSourceFiles_AddedFile_404_IsNotStaleSHA(t *testing.T) {
	headContent := []byte("package newclient\nimport \"net/http\"\nfunc f() { http.Get(\"x\") }\n")
	const baseSHA = "BASE_SHA"

	// Server returns 404 for all base fetches — but for "added" it should never be called.
	srv := serve404ForRef(t, baseSHA, headContent)
	defer srv.Close()

	app := gh.NewAppWithBase(42, srv.URL)

	changedFiles := []gh.PRFile{
		{Filename: "pkg/new_client.go", Status: "added"},
	}
	headSources := map[string][]byte{"pkg/new_client.go": headContent}
	sourceExts := map[string]struct{}{".go": {}}

	baseSources, gaps := app.FetchBaseSourceFiles(context.Background(),
		"tok", "owner", "repo", baseSHA, changedFiles, headSources, sourceExts)

	// nil entry — new file (all caps novel, and cacheable as empty set).
	if content, ok := baseSources["pkg/new_client.go"]; !ok {
		t.Error("expected nil entry for new file in baseSources")
	} else if content != nil {
		t.Errorf("expected nil content for added file, got %d bytes", len(content))
	}

	// No gap of any kind — the nil entry is authoritative and cacheable.
	if len(gaps) != 0 {
		t.Errorf("added file: expected 0 gaps, got %d: %v", len(gaps), gaps)
	}
}

// TestFetchBaseSourceFiles_MajorityModified_404_AllGapStaleSHA verifies that
// when 10 modified files all 404 at base (stale SHA), 10 GapStaleSHA gaps are
// recorded with no GapNotCompared or GapNotScanned contamination.
// The pipeline threshold (staleSHACount*2 > attemptedSourceFiles) will fire on
// this output and conclude ConclusionFailure.
func TestFetchBaseSourceFiles_MajorityModified_404_AllGapStaleSHA(t *testing.T) {
	headContent := []byte("package client\nimport \"net/http\"\nfunc f() { http.Get(\"x\") }\n")
	const (
		baseSHA = "STALE_BASE_SHA"
		n       = 10
	)

	srv := serve404ForRef(t, baseSHA, headContent)
	defer srv.Close()

	app := gh.NewAppWithBase(42, srv.URL)

	changedFiles := make([]gh.PRFile, n)
	headSources := make(map[string][]byte, n)
	sourceExts := map[string]struct{}{".go": {}}
	for i := range changedFiles {
		path := fmt.Sprintf("pkg/svc%d.go", i)
		changedFiles[i] = gh.PRFile{Filename: path, Status: "modified"}
		headSources[path] = headContent
	}

	_, gaps := app.FetchBaseSourceFiles(context.Background(),
		"tok", "owner", "repo", baseSHA, changedFiles, headSources, sourceExts)

	// Exactly n GapStaleSHA gaps — one per file.
	staleSHACount := 0
	for _, g := range gaps {
		if g.Kind == contracts.GapStaleSHA {
			staleSHACount++
		}
	}
	if staleSHACount != n {
		t.Errorf("expected %d GapStaleSHA gaps, got %d (total: %d)", n, staleSHACount, len(gaps))
	}

	// No other gap kinds — all modified-file-404s must be stale_sha.
	for _, g := range gaps {
		if g.Kind != contracts.GapStaleSHA {
			t.Errorf("unexpected gap kind %q for path %q (want stale_sha only)", g.Kind, g.Path)
		}
	}

	// Threshold check: staleSHACount (10) * 2 > attemptedSourceFiles (10) → pipeline fails.
	// This test documents the pipeline's behaviour — the actual ConclusionFailure
	// is set in pipeline.Run; here we just verify the gap count feeds it correctly.
	if staleSHACount*2 <= n {
		t.Errorf("threshold would not fire: %d*2 <= %d", staleSHACount, n)
	}
}
