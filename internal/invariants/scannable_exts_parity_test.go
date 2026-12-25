package invariants_test

// D-61 guard: scannableExts in internal/github/firstrun.go must have the same
// key set as extToLang in internal/scanner/scanner.go. If a language is added
// to the scanner but not to scannableExts (or vice versa), files are silently
// fetched-but-not-parsed or parsed-but-not-fetched — both are silent
// correctness failures.
//
// scannableExts is a local var inside collectSourceFilesPaginated; extToLang
// is an unexported package var. Neither can be imported. This test parses both
// source files with go/parser + go/ast and diffs the extracted key sets.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"testing"
)

func TestScannableExts_MatchesExtToLang_D61(t *testing.T) {
	repoRoot := findRepoRootForD44(t)

	firstrunPath := filepath.Join(repoRoot, "internal", "github", "firstrun.go")
	scannerPath := filepath.Join(repoRoot, "internal", "scanner", "scanner.go")

	scannable := extractMapStringKeys(t, firstrunPath, "scannableExts")
	extToLang := extractMapStringKeys(t, scannerPath, "extToLang")

	// Also extract unsupportedLangExts and remove those keys from consideration —
	// per D-61 wording, unsupportedLangExts is a recognised-but-unparsed set
	// that is expected to be absent from extToLang.
	unsupported := extractMapStringKeys(t, firstrunPath, "unsupportedLangExts")
	for k := range unsupported {
		delete(scannable, k)
	}

	missingInExtToLang := diffKeys(scannable, extToLang)
	missingInScannable := diffKeys(extToLang, scannable)

	if len(missingInExtToLang) > 0 || len(missingInScannable) > 0 {
		t.Errorf("D-61 violation: scannableExts (firstrun.go) and extToLang (scanner.go) key sets diverge.\n"+
			"scannableExts keys: %v\nextToLang keys:     %v\n"+
			"in scannableExts but not extToLang: %v\n"+
			"in extToLang but not scannableExts: %v",
			sortedKeys(scannable), sortedKeys(extToLang),
			missingInExtToLang, missingInScannable)
	}
}

// extractMapStringKeys reads a Go source file, finds the first (local or
// package-level) declaration whose name matches `varName` and whose RHS is a
// composite literal of a map[string]T (T = bool | string), and returns the set
// of string keys in that literal.
func extractMapStringKeys(t *testing.T, path, varName string) map[string]struct{} {
	t.Helper()
	src, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, src, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}

	var found *ast.CompositeLit

	// Recursively walk to find both package-level GenDecls and function-local
	// short-var assignments (a := map[...]...{...}).
	ast.Inspect(file, func(n ast.Node) bool {
		if found != nil {
			return false
		}
		switch node := n.(type) {
		case *ast.ValueSpec:
			for i, name := range node.Names {
				if name.Name != varName {
					continue
				}
				if i < len(node.Values) {
					if cl, ok := node.Values[i].(*ast.CompositeLit); ok {
						found = cl
						return false
					}
				}
			}
		case *ast.AssignStmt:
			// Handle `varName := <expr>` or `varName = <expr>`.
			for i, lhs := range node.Lhs {
				id, ok := lhs.(*ast.Ident)
				if !ok || id.Name != varName {
					continue
				}
				if i < len(node.Rhs) {
					if cl, ok := node.Rhs[i].(*ast.CompositeLit); ok {
						found = cl
						return false
					}
				}
			}
		}
		return true
	})

	if found == nil {
		t.Fatalf("could not find map literal for %q in %s", varName, path)
	}

	keys := make(map[string]struct{}, len(found.Elts))
	for _, elt := range found.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			t.Fatalf("map literal for %q in %s: non-KeyValueExpr element", varName, path)
		}
		lit, ok := kv.Key.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			t.Fatalf("map literal for %q in %s: non-string key %v", varName, path, kv.Key)
		}
		s, err := strconv.Unquote(lit.Value)
		if err != nil {
			t.Fatalf("map literal for %q in %s: unquote %q: %v", varName, path, lit.Value, err)
		}
		keys[s] = struct{}{}
	}
	return keys
}

func diffKeys(a, b map[string]struct{}) []string {
	var out []string
	for k := range a {
		if _, ok := b[k]; !ok {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func sortedKeys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

