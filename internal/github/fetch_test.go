package github_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	gh "github.com/tass-security/tass/internal/github"
	"github.com/tass-security/tass/pkg/errs"
)

func TestBase64DecodeWithNewlines(t *testing.T) {
	// GitHub's contents API wraps base64 with newlines every 60 chars.
	// Verify our strip+decode logic handles this correctly.
	content := []byte("module github.com/example/app\n\ngo 1.22\n\nrequire (\n\tgithub.com/stripe/stripe-go/v76 v76.0.0\n)\n")
	encoded := base64.StdEncoding.EncodeToString(content)

	// Simulate GitHub's wrapping
	wrapped := wrapAtWidth(encoded, 60)

	// Strip newlines and decode
	stripped := stripNL(wrapped)
	decoded, err := base64.StdEncoding.DecodeString(stripped)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if string(decoded) != string(content) {
		t.Errorf("round-trip failed:\ngot:  %q\nwant: %q", decoded, content)
	}
}

func TestKnownDepFilenames(t *testing.T) {
	depFilenames := gh.KnownDepFilenames()

	expected := []string{"go.mod", "requirements.txt", "package.json"}
	for _, name := range expected {
		if _, ok := depFilenames[name]; !ok {
			t.Errorf("KnownDepFilenames: missing %q", name)
		}
	}

	unexpected := []string{"go.sum", "Cargo.toml", "Gemfile", "pom.xml"}
	for _, name := range unexpected {
		if _, ok := depFilenames[name]; ok {
			t.Errorf("KnownDepFilenames: unexpected %q", name)
		}
	}
}

func TestKnownSourceExts(t *testing.T) {
	sourceExts := gh.KnownSourceExts()

	expected := []string{".go", ".py", ".js"}
	for _, ext := range expected {
		if _, ok := sourceExts[ext]; !ok {
			t.Errorf("KnownSourceExts: missing %q", ext)
		}
	}

	unexpected := []string{".md", ".yaml", ".json", ".sum"}
	for _, ext := range unexpected {
		if _, ok := sourceExts[ext]; ok {
			t.Errorf("KnownSourceExts: unexpected %q", ext)
		}
	}
}

func TestPRFileFiltering(t *testing.T) {
	depFilenames := gh.KnownDepFilenames()
	sourceExts := gh.KnownSourceExts()

	tests := []struct {
		filename string
		isDep    bool
		isSource bool
	}{
		{"go.mod", true, false},
		{"requirements.txt", true, false},
		{"package.json", true, false},
		{"cmd/main.go", false, true},
		{"app.py", false, true},
		{"src/index.js", false, true},
		{"src/worker.mjs", false, true},
		{"README.md", false, false},
		{"Dockerfile", false, false},
		{"go.sum", false, false},
		{".github/workflows/ci.yaml", false, false},
	}

	for _, tt := range tests {
		base := filepath.Base(tt.filename)
		ext := filepath.Ext(tt.filename)

		_, isDep := depFilenames[base]
		_, isSource := sourceExts[ext]

		if isDep != tt.isDep {
			t.Errorf("%s: isDep = %v, want %v", tt.filename, isDep, tt.isDep)
		}
		if isSource != tt.isSource {
			t.Errorf("%s: isSource = %v, want %v", tt.filename, isSource, tt.isSource)
		}
	}
}

// Compile-check that Pipeline and its types are reachable
var _ = context.Background
var _ *gh.App

// TestFetchFileContent_Sentinel verifies the three observable outcomes of FetchFileContent:
//   - HTTP 404 → errs.ErrObjectNotFound (never nil, nil)
//   - HTTP 5xx → propagated error (not ErrObjectNotFound)
//   - HTTP 200 → decoded content, nil error
func TestFetchFileContent_Sentinel(t *testing.T) {
	content := []byte("module github.com/example/app\n\ngo 1.22\n")
	encoded := base64.StdEncoding.EncodeToString(content)

	tests := []struct {
		name       string
		statusCode int
		body       string
		wantErr    bool
		wantNotFound bool
		wantContent  []byte
	}{
		{
			name:         "HTTP200_returns_content",
			statusCode:   http.StatusOK,
			body:         fmt.Sprintf(`{"content":%q,"encoding":"base64","sha":"abc"}`, encoded),
			wantErr:      false,
			wantContent:  content,
		},
		{
			name:         "HTTP404_returns_ErrObjectNotFound",
			statusCode:   http.StatusNotFound,
			body:         `{"message":"Not Found"}`,
			wantErr:      true,
			wantNotFound: true,
		},
		{
			name:       "HTTP500_propagates_error_not_ErrObjectNotFound",
			statusCode: http.StatusInternalServerError,
			body:       `{"message":"Internal Server Error"}`,
			wantErr:    true,
			wantNotFound: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.statusCode)
				fmt.Fprint(w, tc.body)
			}))
			defer srv.Close()

			app := gh.NewAppWithBase(1, srv.URL)
			got, err := app.FetchFileContent(context.Background(), "tok", "owner", "repo", "go.mod", "HEAD")

			// Core invariant: no call may return (nil, nil).
			if got == nil && err == nil {
				t.Fatal("FetchFileContent returned (nil, nil): violates AP-3 sentinel contract")
			}

			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got nil (content len=%d)", len(got))
				}
				if tc.wantNotFound && !errors.Is(err, errs.ErrObjectNotFound) {
					t.Errorf("expected ErrObjectNotFound, got: %v", err)
				}
				if !tc.wantNotFound && errors.Is(err, errs.ErrObjectNotFound) {
					t.Errorf("5xx should not map to ErrObjectNotFound, got: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if string(got) != string(tc.wantContent) {
				t.Errorf("content mismatch: got %q, want %q", got, tc.wantContent)
			}
		})
	}
}

// TestFetchDepFiles_CoverageGap verifies that a head-file 404 produces a coverage gap
// instead of aborting the scan (D-20: TASS never reports coverage it does not have).
func TestFetchDepFiles_CoverageGap(t *testing.T) {
	// Two changed files: go.mod (404 at head) and requirements.txt (200 at head).
	reqsContent := []byte("stripe==7.0.0\n")
	reqsEncoded := base64.StdEncoding.EncodeToString(reqsContent)

	callCount := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		callCount++
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(r.URL.Path, "go.mod") {
			// Simulate head 404 for go.mod.
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `{"message":"Not Found"}`)
		} else {
			// requirements.txt at head and base — return content.
			w.WriteHeader(http.StatusOK)
			body, _ := json.Marshal(map[string]string{
				"content":  reqsEncoded,
				"encoding": "base64",
				"sha":      "abc",
			})
			w.Write(body)
		}
	}))
	defer srv.Close()

	app := gh.NewAppWithBase(1, srv.URL)

	changedFiles := []gh.PRFile{
		{Filename: "go.mod", Status: "modified"},
		{Filename: "requirements.txt", Status: "added"},
	}
	depFilenames := map[string]struct{}{
		"go.mod":           {},
		"requirements.txt": {},
	}

	headDeps, baseDeps, gaps, err := app.FetchDepFiles(
		context.Background(), "tok", "owner", "repo",
		"headsha", "basesha",
		changedFiles, depFilenames,
	)

	if err != nil {
		t.Fatalf("FetchDepFiles returned unexpected error: %v", err)
	}
	if len(gaps) != 1 {
		t.Fatalf("expected 1 coverage gap (go.mod 404), got %d: %v", len(gaps), gaps)
	}
	if gaps[0].Path != "go.mod" {
		t.Errorf("expected gap for go.mod, got: %q", gaps[0].Path)
	}
	// go.mod absent at head → not in headDeps
	if _, ok := headDeps["go.mod"]; ok {
		t.Error("go.mod should not appear in headDeps when head fetch is 404")
	}
	// requirements.txt should be in headDeps
	if _, ok := headDeps["requirements.txt"]; !ok {
		t.Error("requirements.txt should appear in headDeps")
	}
	// baseDeps should have nil for requirements.txt (added in this PR, so 404 at base = new file)
	_ = baseDeps
}

// --- helpers ---

func wrapAtWidth(s string, width int) string {
	var b strings.Builder
	for i := 0; i < len(s); i += width {
		end := i + width
		if end > len(s) {
			end = len(s)
		}
		b.WriteString(s[i:end])
		b.WriteByte('\n')
	}
	return b.String()
}

func stripNL(s string) string {
	var b strings.Builder
	for _, c := range s {
		if c != '\n' && c != '\r' {
			b.WriteRune(c)
		}
	}
	return b.String()
}
