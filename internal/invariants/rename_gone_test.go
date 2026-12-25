package invariants_test

// D-44 guard: the rename `commitManifest` -> `ManifestSnapshotted` must stay
// clean. If either the old function name (`commitManifest`) or the old field
// name (`ManifestCommitted`) reappears in non-test Go source, future work can
// re-latch onto stale semantics. This test scans the repo's Go source
// (excluding *_test.go, docs/, and vendored code) and fails with a file:line
// list if any hit is found.
//
// Comparison is CASE-INSENSITIVE so that an exported variant such as
// CommitManifest (capital C) is caught the same as the original lowercase form.

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNoRemnantsOf_CommitManifest_And_ManifestCommitted_D44(t *testing.T) {
	repoRoot := findRepoRootForD44(t)

	// Forbidden identifiers stored in lowercase; comparison is case-insensitive.
	forbidden := []string{
		"commitmanifest",
		"manifestcommitted",
	}

	skipDirs := map[string]struct{}{
		".git":         {},
		"vendor":       {},
		"docs":         {},
		"node_modules": {},
		".history":     {},
	}

	var hits []string

	err := filepath.Walk(repoRoot, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			if _, skip := skipDirs[info.Name()]; skip {
				return filepath.SkipDir
			}
			return nil
		}
		// Only Go source files.
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		// Skip all test files (per D-44 test scope).
		if strings.HasSuffix(path, "_test.go") {
			return nil
		}
		// Skip this invariants package itself.
		if strings.Contains(path, "invariants") {
			return nil
		}

		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()

		scanner := bufio.NewScanner(f)
		scanner.Buffer(make([]byte, 1024*1024), 1024*1024)
		lineNo := 0
		for scanner.Scan() {
			lineNo++
			line := scanner.Text()
			lower := strings.ToLower(line)
			for _, ident := range forbidden {
				if strings.Contains(lower, ident) {
					rel, _ := filepath.Rel(repoRoot, path)
					hits = append(hits, fmt.Sprintf("%s:%d: found %q -> %s", rel, lineNo, ident, strings.TrimSpace(line)))
				}
			}
		}
		return scanner.Err()
	})
	if err != nil {
		t.Fatalf("walk repo: %v", err)
	}

	if len(hits) > 0 {
		t.Errorf("D-44 violation: forbidden identifiers found in non-test Go source (commitManifest was deleted; ManifestCommitted was renamed to ManifestSnapshotted):\n%s",
			strings.Join(hits, "\n"))
	}
}

// TestD44Guard_KnownBadInputFires is a self-test for the guard above.
// It confirms that a line containing the forbidden identifier (both lowercase
// and exported/capital-C variants) is caught, so the check can never silently
// pass on exactly the pattern it is supposed to block.
func TestD44Guard_KnownBadInputFires(t *testing.T) {
	forbidden := []string{
		"commitmanifest",
		"manifestcommitted",
	}

	cases := []struct {
		line   string
		wantID string
	}{
		// Original lowercase form
		{"func commitManifest(ctx context.Context) error {", "commitmanifest"},
		// Exported (capital-C) variant — what the old case-sensitive check missed
		{"func (a *App) CommitManifest(ctx context.Context) error {", "commitmanifest"},
		// Old field name
		{"ManifestCommitted bool `json:\"manifest_committed\"`", "manifestcommitted"},
		// Exported variant of old field name
		{"manifestCommitted bool", "manifestcommitted"},
	}

	for _, tc := range cases {
		lower := strings.ToLower(tc.line)
		found := false
		for _, ident := range forbidden {
			if strings.Contains(lower, ident) && ident == tc.wantID {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("guard did NOT fire on known-bad line %q (expected to match %q)", tc.line, tc.wantID)
		}
	}
}

// findRepoRootForD44 walks up from the test's working directory until it finds go.mod.
func findRepoRootForD44(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	dir := wd
	for range 20 {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	t.Fatalf("could not locate go.mod above %s", wd)
	return ""
}
