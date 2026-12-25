package invariants_test

// D-65 guard: SweepStaleBaselines must format its cutoff timestamp using the
// SQLite-compatible layout "2006-01-02 15:04:05" (space separator). Using
// time.RFC3339 (T separator + zone suffix) produced a ' ' < 'T' string-
// compare bug against SQLite's datetime('now'), making every live baseline
// compare as permanently stale — the sweep would restart every running
// baseline immediately.
//
// This test inspects the SweepStaleBaselines source and asserts:
//   (a) the SQLite layout literal "2006-01-02 15:04:05" is present, and
//   (b) neither time.RFC3339 nor an obvious 'T'-separator format like
//       "2006-01-02T15:04:05" appears inside the function body.

import (
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSweepStaleBaselines_UsesSQLiteDatetimeFormat_D65(t *testing.T) {
	repoRoot := findRepoRootForD44(t)
	storagePath := filepath.Join(repoRoot, "internal", "storage", "storage.go")

	src, err := os.ReadFile(storagePath)
	if err != nil {
		t.Fatalf("read %s: %v", storagePath, err)
	}
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, storagePath, src, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", storagePath, err)
	}

	var fn *ast.FuncDecl
	ast.Inspect(file, func(n ast.Node) bool {
		if fd, ok := n.(*ast.FuncDecl); ok && fd.Name != nil && fd.Name.Name == "SweepStaleBaselines" {
			fn = fd
			return false
		}
		return true
	})
	if fn == nil {
		t.Fatalf("could not find SweepStaleBaselines function in %s", storagePath)
	}

	var buf strings.Builder
	if err := printer.Fprint(&buf, fset, fn); err != nil {
		t.Fatalf("print function: %v", err)
	}
	body := buf.String()

	const sqliteLayout = `"2006-01-02 15:04:05"`
	if !strings.Contains(body, sqliteLayout) {
		t.Errorf("D-65 violation: SweepStaleBaselines must format its cutoff with the SQLite layout %s (space separator, no timezone). Function body:\n%s",
			sqliteLayout, body)
	}

	// Forbidden formats (RFC3339-style with 'T' separator).
	forbidden := []string{
		"time.RFC3339",
		`"2006-01-02T15:04:05"`,
		`"2006-01-02T15:04:05Z"`,
		`"2006-01-02T15:04:05Z07:00"`,
	}
	for _, bad := range forbidden {
		if strings.Contains(body, bad) {
			t.Errorf("D-65 violation: SweepStaleBaselines must NOT use %s (T separator sorts after space in SQLite string compare, making every live baseline appear stale). Function body:\n%s",
				bad, body)
		}
	}
}
