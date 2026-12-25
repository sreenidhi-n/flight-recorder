package scanner

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	sitter "github.com/smacker/go-tree-sitter"
	"gopkg.in/yaml.v3"
)

// knownLanguages maps rules subdirectory names to language identifiers.
// Add a new entry here when support for an additional language is added,
// along with a corresponding case in grammarForLang.
var knownLanguages = map[string]string{
	"go":         "go",
	"python":     "python",
	"javascript": "javascript",
}

// LoadRulesResult is the output of LoadRules: the compiled rule map plus a
// stable hash of the loaded rule content for use as a cache key (J-1/D-26).
type LoadRulesResult struct {
	Rules     map[string][]*Rule
	RulesHash string // 16-char hex — sha256 of sorted (lang+name+scm+meta) content
}

// LoadRules walks rulesDir, loads every .scm file that has a .meta.yaml sidecar,
// compiles each query against the appropriate grammar, and returns a map of
// language → compiled rules plus a stable content hash.
//
// Rules without a .meta.yaml sidecar are skipped with a warning.
// Rules with an empty or missing symbol_capture field are skipped with an error log.
// Unknown language directories are skipped silently.
func LoadRules(rulesDir string) (LoadRulesResult, error) {
	result := make(map[string][]*Rule)
	h := sha256.New()

	entries, err := os.ReadDir(rulesDir)
	if err != nil {
		return LoadRulesResult{}, fmt.Errorf("rules.LoadRules: read dir %q: %w", rulesDir, err)
	}

	// os.ReadDir returns entries in directory order (alphabetical on most OSes).
	// We write the directory name into the hash before each language block so
	// that adding a new language directory changes the hash even if rule content
	// is unchanged.
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}

		lang, ok := knownLanguages[entry.Name()]
		if !ok {
			slog.Debug("rules: skipping unknown language directory", "dir", entry.Name())
			continue
		}

		grammar := grammarForLang(lang)
		if grammar == nil {
			slog.Warn("rules: no grammar registered for language", "lang", lang)
			continue
		}

		fmt.Fprintf(h, "lang:%s\n", lang)
		langDir := filepath.Join(rulesDir, entry.Name())
		rules, err := loadLangRules(langDir, lang, grammar, h)
		if err != nil {
			return LoadRulesResult{}, fmt.Errorf("rules.LoadRules: language %q: %w", lang, err)
		}
		if len(rules) > 0 {
			result[lang] = append(result[lang], rules...)
		}
	}

	return LoadRulesResult{
		Rules:     result,
		RulesHash: hex.EncodeToString(h.Sum(nil))[:16],
	}, nil
}

// loadLangRules loads all rules from a single language directory.
// h receives the rule file contents for hash accumulation (J-1/D-26).
func loadLangRules(dir, lang string, grammar *sitter.Language, h io.Writer) ([]*Rule, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read dir %q: %w", dir, err)
	}

	var rules []*Rule
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".scm") {
			continue
		}

		ruleName := strings.TrimSuffix(entry.Name(), ".scm")
		scmPath := filepath.Join(dir, entry.Name())
		metaPath := filepath.Join(dir, ruleName+".meta.yaml")

		// Load query source.
		queryBytes, err := os.ReadFile(scmPath)
		if err != nil {
			return nil, fmt.Errorf("read query %q: %w", scmPath, err)
		}

		// Load metadata sidecar — required.
		metaBytes, err := os.ReadFile(metaPath)
		if err != nil {
			slog.Warn("rules: missing .meta.yaml for rule, skipping",
				"rule", scmPath, "expected", metaPath)
			continue
		}

		var meta RuleMeta
		if err := yaml.Unmarshal(metaBytes, &meta); err != nil {
			return nil, fmt.Errorf("parse meta %q: %w", metaPath, err)
		}

		if meta.SymbolCapture == "" {
			slog.Error("rules: rule has empty symbol_capture, skipping",
				"rule", scmPath)
			continue
		}
		if meta.CapID == "" {
			slog.Error("rules: rule has empty cap_id, skipping", "rule", scmPath)
			continue
		}
		if meta.Confidence <= 0 {
			slog.Error("rules: rule has zero confidence, skipping", "rule", scmPath)
			continue
		}

		// Compile the tree-sitter query against the language grammar.
		query, err := sitter.NewQuery(queryBytes, grammar)
		if err != nil {
			return nil, fmt.Errorf("compile query %q: %w", scmPath, err)
		}

		// Feed name + content into the hash while we have them in memory.
		fmt.Fprintf(h, "rule:%s\n", ruleName)
		h.Write(queryBytes)
		h.Write(metaBytes)

		rules = append(rules, &Rule{
			Query:    query,
			Meta:     meta,
			Language: lang,
			Name:     ruleName,
		})

		slog.Debug("rules: loaded rule", "lang", lang, "rule", ruleName,
			"category", meta.Category, "confidence", meta.Confidence)
	}

	return rules, nil
}

// NewASTScannerFromDir constructs an ASTScanner by loading all rules from rulesDir.
// This is the production constructor used by the CLI and webhook handler.
func NewASTScannerFromDir(rulesDir string) (*ASTScanner, error) {
	res, err := LoadRules(rulesDir)
	if err != nil {
		return nil, fmt.Errorf("scanner.NewASTScannerFromDir: %w", err)
	}
	sc := NewASTScanner(res.Rules)
	sc.RulesHash = res.RulesHash
	return sc, nil
}

// NewASTScannerFromFS constructs an ASTScanner from an fs.FS (e.g. an embed.FS).
// The FS must have language subdirectories ("go/", "python/", "javascript/")
// at its root, each containing .scm + .meta.yaml rule pairs.
func NewASTScannerFromFS(fsys fs.FS) (*ASTScanner, error) {
	res, err := loadRulesFromFS(fsys)
	if err != nil {
		return nil, fmt.Errorf("scanner.NewASTScannerFromFS: %w", err)
	}
	sc := NewASTScanner(res.Rules)
	sc.RulesHash = res.RulesHash
	return sc, nil
}

// loadRulesFromFS is the fs.FS equivalent of LoadRules.
func loadRulesFromFS(fsys fs.FS) (LoadRulesResult, error) {
	result := make(map[string][]*Rule)
	h := sha256.New()

	entries, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return LoadRulesResult{}, fmt.Errorf("loadRulesFromFS: read root: %w", err)
	}

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		lang, ok := knownLanguages[entry.Name()]
		if !ok {
			continue
		}
		grammar := grammarForLang(lang)
		if grammar == nil {
			slog.Warn("rules: no grammar for language", "lang", lang)
			continue
		}

		fmt.Fprintf(h, "lang:%s\n", lang)
		langFS, err := fs.Sub(fsys, entry.Name())
		if err != nil {
			return LoadRulesResult{}, fmt.Errorf("loadRulesFromFS: sub-FS %q: %w", entry.Name(), err)
		}
		rules, err := loadLangRulesFromFS(langFS, lang, grammar, h)
		if err != nil {
			return LoadRulesResult{}, fmt.Errorf("loadRulesFromFS: language %q: %w", lang, err)
		}
		if len(rules) > 0 {
			result[lang] = append(result[lang], rules...)
		}
	}
	return LoadRulesResult{
		Rules:     result,
		RulesHash: hex.EncodeToString(h.Sum(nil))[:16],
	}, nil
}

// loadLangRulesFromFS is the fs.FS equivalent of loadLangRules.
// h receives rule file contents for hash accumulation (J-1/D-26).
func loadLangRulesFromFS(langFS fs.FS, lang string, grammar *sitter.Language, h io.Writer) ([]*Rule, error) {
	entries, err := fs.ReadDir(langFS, ".")
	if err != nil {
		return nil, fmt.Errorf("read lang dir: %w", err)
	}

	var rules []*Rule
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".scm") {
			continue
		}
		ruleName := strings.TrimSuffix(entry.Name(), ".scm")

		queryBytes, err := readFSFile(langFS, entry.Name())
		if err != nil {
			return nil, fmt.Errorf("read query %q: %w", entry.Name(), err)
		}
		metaBytes, err := readFSFile(langFS, ruleName+".meta.yaml")
		if err != nil {
			slog.Warn("rules: missing .meta.yaml, skipping", "rule", entry.Name())
			continue
		}

		var meta RuleMeta
		if err := yaml.Unmarshal(metaBytes, &meta); err != nil {
			return nil, fmt.Errorf("parse meta %q: %w", ruleName, err)
		}
		if meta.SymbolCapture == "" || meta.CapID == "" || meta.Confidence <= 0 {
			slog.Error("rules: invalid meta, skipping", "rule", ruleName)
			continue
		}

		query, err := sitter.NewQuery(queryBytes, grammar)
		if err != nil {
			return nil, fmt.Errorf("compile query %q: %w", ruleName, err)
		}

		fmt.Fprintf(h, "rule:%s\n", ruleName)
		h.Write(queryBytes)
		h.Write(metaBytes)

		rules = append(rules, &Rule{Query: query, Meta: meta, Language: lang, Name: ruleName})
		slog.Debug("rules: loaded (embedded)", "lang", lang, "rule", ruleName)
	}
	return rules, nil
}

func readFSFile(fsys fs.FS, name string) ([]byte, error) {
	f, err := fsys.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(f)
}
