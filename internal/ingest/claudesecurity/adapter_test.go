package claudesecurity_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/tass-security/tass/internal/ingest/claudesecurity"
)

func TestAdapter_ParseV1_BasicFinding(t *testing.T) {
	jsonl := `{"id":"F1","title":"SQL Injection","impact":"DB read","file":"internal/db/query.go","line":42,"description":"desc","exploit_scenario":"attacker sends \\' OR 1=1","preconditions":[],"category":"sql-injection","severity":"HIGH","confidence":"high","recommendation":"use params","cwe_id":"CWE-89","snippet":"db.Query(q)","symbol":"Query"}`
	a := claudesecurity.New()
	findings, err := a.Parse(strings.NewReader(jsonl))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("want 1 finding, got %d", len(findings))
	}
	f := findings[0]
	if f.SourceID != "F1" {
		t.Errorf("SourceID: want F1, got %q", f.SourceID)
	}
	if f.Severity != "HIGH" {
		t.Errorf("Severity: want HIGH, got %q", f.Severity)
	}
	if f.CWEID != "CWE-89" {
		t.Errorf("CWEID: want CWE-89, got %q", f.CWEID)
	}
	if len(f.LocationHints) != 1 {
		t.Fatalf("want 1 LocationHint, got %d", len(f.LocationHints))
	}
	hint := f.LocationHints[0]
	if hint.File != "internal/db/query.go" {
		t.Errorf("Hint.File: want internal/db/query.go, got %q", hint.File)
	}
	if hint.Line != 42 {
		t.Errorf("Hint.Line: want 42, got %d", hint.Line)
	}
	if hint.Symbol != "Query" {
		t.Errorf("Hint.Symbol: want Query, got %q", hint.Symbol)
	}
}

// PP-1: explicit unrecognized version must abort with ErrUnrecognizedVersion, never degrade.
func TestAdapter_UnrecognizedVersion_HardError(t *testing.T) {
	// A v2 file that happens to look parseable at the JSON level.
	jsonl := `{"id":"F1","title":"XSS","file":"src/app.js","line":10,"description":"d","exploit_scenario":"e","category":"xss","severity":"HIGH","confidence":"high","format_version":"2"}`
	a := claudesecurity.New()
	_, err := a.Parse(strings.NewReader(jsonl))
	if err == nil {
		t.Fatal("expected error for unrecognized format_version, got nil")
	}
	if !errors.Is(err, claudesecurity.ErrUnrecognizedVersion) {
		t.Errorf("want ErrUnrecognizedVersion, got: %v", err)
	}
}

// PP-1: absent format_version must be treated as v1 (backward compat).
func TestAdapter_AbsentVersion_TreatedAsV1(t *testing.T) {
	jsonl := `{"id":"F2","title":"Path Traversal","file":"api/files.go","line":99,"description":"d","exploit_scenario":"e","category":"path-traversal","severity":"MEDIUM","confidence":"medium"}`
	a := claudesecurity.New()
	findings, err := a.Parse(strings.NewReader(jsonl))
	if err != nil {
		t.Fatalf("absent format_version must not error (backward compat): %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("want 1 finding, got %d", len(findings))
	}
}

// PP-2: a finding with no file → no LocationHints → no_hint bucket downstream.
func TestAdapter_EmptyFile_NoLocationHints(t *testing.T) {
	jsonl := `{"id":"F3","title":"Hardcoded Secret","file":"","line":0,"description":"d","exploit_scenario":"e","category":"hardcoded-secret","severity":"LOW","confidence":"low"}`
	a := claudesecurity.New()
	findings, err := a.Parse(strings.NewReader(jsonl))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("want 1 finding, got %d", len(findings))
	}
	if len(findings[0].LocationHints) != 0 {
		t.Errorf("empty file must produce 0 LocationHints, got %d", len(findings[0].LocationHints))
	}
}

// File path normalization: leading "./" must be stripped.
func TestAdapter_FileNormalization(t *testing.T) {
	jsonl := `{"id":"F4","title":"SSRF","file":"./internal/http/client.go","line":15,"description":"d","exploit_scenario":"e","category":"ssrf","severity":"HIGH","confidence":"high"}`
	a := claudesecurity.New()
	findings, err := a.Parse(strings.NewReader(jsonl))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(findings[0].LocationHints) != 1 {
		t.Fatalf("want 1 hint")
	}
	if findings[0].LocationHints[0].File != "internal/http/client.go" {
		t.Errorf("leading ./ not stripped: got %q", findings[0].LocationHints[0].File)
	}
}
