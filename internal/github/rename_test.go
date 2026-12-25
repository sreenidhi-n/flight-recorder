package github_test

// Tests for OQ-5 renamed-file handling.
//
// TestFetchDepFiles_RenamedFile_FetchesByPreviousFilename — Test 4:
//   proves the fetch layer keys base fetches by previous_filename.
//
// TestPipeline_Rename_ZeroNovelCaps — I-2 compose test:
//   renamed file carrying three pre-existing AST capabilities → ZERO novel caps
//   end-to-end (fetch → scanner → subtraction). Guards against the two-part
//   failure where each half is right but the map key is off by a path separator.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	sitter "github.com/smacker/go-tree-sitter"
	"github.com/smacker/go-tree-sitter/golang"
	gh "github.com/tass-security/tass/internal/github"
	"github.com/tass-security/tass/internal/scanner"
	"github.com/tass-security/tass/pkg/contracts"
)

// TestFetchDepFiles_RenamedFile_FetchesByPreviousFilename verifies that when a
// dep file is renamed, FetchDepFiles fetches the base version by the old path.
// Currently FAILS: base fetch uses f.Filename (404 at base) not PreviousFilename.
func TestFetchDepFiles_RenamedFile_FetchesByPreviousFilename(t *testing.T) {
	oldContent := []byte("requests==2.31.0\n")
	newContent := []byte("requests==2.31.0\nhttpx==0.27.0\n")
	oldEncoded := base64.StdEncoding.EncodeToString(oldContent)
	newEncoded := base64.StdEncoding.EncodeToString(newContent)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(r.URL.Path, "new/requirements.txt"):
			body, _ := json.Marshal(map[string]string{
				"content": newEncoded, "encoding": "base64", "sha": "head",
			})
			w.Write(body)
		case strings.Contains(r.URL.Path, "old/requirements.txt"):
			body, _ := json.Marshal(map[string]string{
				"content": oldEncoded, "encoding": "base64", "sha": "base",
			})
			w.Write(body)
		default:
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `{"message":"Not Found"}`)
		}
	}))
	defer srv.Close()

	app := gh.NewAppWithBase(1, srv.URL)
	changedFiles := []gh.PRFile{
		{
			Filename:         "new/requirements.txt",
			PreviousFilename: "old/requirements.txt",
			Status:           "renamed",
		},
	}

	_, baseDeps, gaps, err := app.FetchDepFiles(
		context.Background(), "tok", "owner", "repo",
		"headsha", "basesha",
		changedFiles, map[string]struct{}{"requirements.txt": {}},
	)
	if err != nil {
		t.Fatalf("FetchDepFiles error: %v", err)
	}
	if len(gaps) != 0 {
		t.Errorf("renamed dep file must not produce a gap; got: %v", gaps)
	}
	content, ok := baseDeps["new/requirements.txt"]
	if !ok {
		t.Fatalf("base dep must be keyed by new filename; got keys: %v", renameMapKeys(baseDeps))
	}
	if content == nil {
		t.Errorf("base dep content must not be nil for a renamed file with base content")
	}
}

// TestPipeline_Rename_ZeroNovelCaps is the I-2 compose test.
// A file renamed with three pre-existing HTTP capabilities must yield ZERO novel
// capabilities — verifying that the fetch keying (previous_filename) and the
// scanner subtraction (ScanRemote baseSources) compose correctly.
func TestPipeline_Rename_ZeroNovelCaps(t *testing.T) {
	src := []byte(`package client
import "net/http"
func get()  { http.Get("https://api.example.com") }
func post() { http.Post("https://api.example.com", "application/json", nil) }
func del()  { http.Post("https://api.example.com/del", "application/json", nil) }
`)
	encoded := base64.StdEncoding.EncodeToString(src)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(r.URL.Path, "client.go") {
			body, _ := json.Marshal(map[string]string{
				"content": encoded, "encoding": "base64", "sha": "abc",
			})
			w.Write(body)
			return
		}
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, `{"message":"Not Found"}`)
	}))
	defer srv.Close()

	app := gh.NewAppWithBase(1, srv.URL)

	changedFiles := []gh.PRFile{
		{
			Filename:         "internal/new_client.go",
			PreviousFilename: "internal/old_client.go",
			Status:           "renamed",
		},
	}
	sourceExts := map[string]struct{}{".go": {}}

	// Step A: fetch head sources (uses new filename)
	headSources, headGaps, err := app.FetchSourceFiles(
		context.Background(), "tok", "owner", "repo",
		"headsha", changedFiles, sourceExts,
	)
	if err != nil {
		t.Fatalf("FetchSourceFiles: %v", err)
	}
	if len(headGaps) != 0 {
		t.Errorf("unexpected head gaps: %v", headGaps)
	}

	// Step B: fetch base via previous_filename, key by new filename.
	// This is what pipeline step 5b does post-T-2.
	baseContent, err := app.FetchFileContent(
		context.Background(), "tok", "owner", "repo",
		"internal/old_client.go", "basesha",
	)
	if err != nil {
		t.Fatalf("FetchFileContent (base, previous_filename): %v", err)
	}
	baseSources := map[string][]byte{
		"internal/new_client.go": baseContent,
	}

	// Step C: scan with base subtraction.
	rules := buildRenameTestHTTPRule(t)
	sc := scanner.New(scanner.DefaultRegistry, scanner.NewASTScanner(rules))

	cs, err := sc.ScanRemote(headSources, nil, baseSources, nil)
	if err != nil {
		t.Fatalf("ScanRemote: %v", err)
	}

	var astCaps []contracts.Capability
	for _, c := range cs.Capabilities {
		if c.Source == contracts.LayerAST {
			astCaps = append(astCaps, c)
		}
	}
	if len(astCaps) != 0 {
		t.Errorf("renamed file with identical caps: expected 0 novel AST caps, got %d: %v",
			len(astCaps), renameCapIDs(astCaps))
	}
}

// buildRenameTestHTTPRule compiles the http_client query against the Go grammar.
// Duplicated from ast_test.go because that file is in package scanner_test and
// not accessible from package github_test.
func buildRenameTestHTTPRule(t *testing.T) map[string][]*scanner.Rule {
	t.Helper()
	const httpClientQuery = `
(call_expression
  function: (selector_expression
    operand: (identifier) @pkg
    field: (field_identifier) @method)
  (#match? @pkg "^http$")
  (#match? @method "^(Get|Post|Put|Delete|Head|Do|PostForm)$"))`

	q, err := sitter.NewQuery([]byte(httpClientQuery), golang.GetLanguage())
	if err != nil {
		t.Fatalf("compile http_client query: %v", err)
	}
	return map[string][]*scanner.Rule{
		"go": {{
			Query:    q,
			Language: "go",
			Name:     "http_client",
			Meta: scanner.RuleMeta{
				Category:      contracts.CatNetworkAccess,
				Name:          "HTTP client outbound request",
				Confidence:    0.95,
				CapID:         "net/http:client",
				SymbolCapture: "method",
			},
		}},
	}
}

func renameMapKeys(m map[string][]byte) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	return keys
}

func renameCapIDs(caps []contracts.Capability) []string {
	ids := make([]string, len(caps))
	for i, c := range caps {
		ids[i] = c.ID
	}
	return ids
}
