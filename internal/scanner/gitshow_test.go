package scanner

// Internal tests for gitShowFile and validateRef. These functions are
// unexported, so they live in package scanner (not scanner_test).

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// initGitRepo initialises a git repo in dir with minimal config.
func initGitRepo(t *testing.T, dir string) {
	t.Helper()
	for _, args := range [][]string{
		{"init"},
		{"config", "user.email", "test@example.com"},
		{"config", "user.name", "Test"},
	} {
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
}

func gitCommit(t *testing.T, dir, msg string) {
	t.Helper()
	for _, args := range [][]string{
		{"add", "."},
		{"commit", "-m", msg},
	} {
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
}

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
}

// TestGitShowFile covers all observable outcomes of gitShowFile.
func TestGitShowFile(t *testing.T) {
	dir := t.TempDir()
	initGitRepo(t, dir)

	// Seed the repo: one normal file and one zero-length file.
	writeTestFile(t, filepath.Join(dir, "foo.go"), "package foo\n")
	writeTestFile(t, filepath.Join(dir, "empty.go"), "")
	gitCommit(t, dir, "initial")

	tests := []struct {
		name         string
		path         string
		wantErr      bool
		wantNotFound bool   // expect ErrObjectNotFound specifically
		wantContent  []byte // nil = don't check content
	}{
		{
			name:        "FileExists",
			path:        "foo.go",
			wantContent: []byte("package foo\n"),
		},
		{
			name:         "FileAbsentAtValidRef",
			path:         "does_not_exist.go",
			wantErr:      true,
			wantNotFound: true,
		},
		{
			// A zero-length tracked file must return ([]byte{}, nil) — not
			// (nil, ErrObjectNotFound). Misreading empty as absent produces an
			// empty base capability set in T-2, reintroducing AP-1 through a side door.
			name:        "FileExistsButEmpty",
			path:        "empty.go",
			wantErr:     false,
			wantContent: []byte{},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := gitShowFile(dir, "HEAD", tc.path)

			// Core invariant: no call may return (nil, nil).
			if got == nil && err == nil {
				t.Fatal("gitShowFile returned (nil, nil): violates AP-3 sentinel contract")
			}

			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got nil (content len=%d)", len(got))
				}
				if tc.wantNotFound && !errors.Is(err, ErrObjectNotFound) {
					t.Errorf("expected ErrObjectNotFound, got: %v", err)
				}
				return
			}

			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tc.wantContent != nil && string(got) != string(tc.wantContent) {
				t.Errorf("content mismatch: got %q, want %q", got, tc.wantContent)
			}
		})
	}

	// NonExitErrorPropagates: when git cannot be executed at all (not an exit
	// error), the error must propagate and must NOT be ErrObjectNotFound.
	// Rationale: fork/exec failures, context cancellations, and corrupt pack
	// files are operational errors, not "file absent" signals. Mapping them to
	// ErrObjectNotFound would produce an empty base capability set and
	// reintroduce AP-1.
	//
	// We simulate this by pointing PATH at an empty dir so exec.Command("git")
	// fails to locate the binary. The repo is set up before PATH is changed.
	t.Run("NonExitErrorPropagates", func(t *testing.T) {
		repoDir := t.TempDir()
		initGitRepo(t, repoDir)
		writeTestFile(t, filepath.Join(repoDir, "x.go"), "package x\n")
		gitCommit(t, repoDir, "initial")

		// Remove git from PATH after repo setup. t.Setenv restores on cleanup.
		t.Setenv("PATH", t.TempDir())

		_, err := gitShowFile(repoDir, "HEAD", "x.go")
		if err == nil {
			t.Fatal("expected error when git is not executable, got nil")
		}
		if errors.Is(err, ErrObjectNotFound) {
			t.Error("fork/exec failure must not map to ErrObjectNotFound")
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			t.Error("expected a non-ExitError but got *exec.ExitError")
		}
	})
}

// TestValidateRef covers all outcomes of validateRef.
func TestValidateRef(t *testing.T) {
	dir := t.TempDir()
	initGitRepo(t, dir)
	writeTestFile(t, filepath.Join(dir, "x.go"), "package x\n")
	gitCommit(t, dir, "initial")

	t.Run("ValidRef", func(t *testing.T) {
		if err := validateRef(dir, "HEAD"); err != nil {
			t.Errorf("HEAD is a valid ref, expected nil error: %v", err)
		}
	})

	t.Run("BadRef", func(t *testing.T) {
		// Looks like a SHA but names no real object.
		if err := validateRef(dir, "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef"); err == nil {
			t.Error("expected error for non-existent SHA, got nil")
		}
	})

	t.Run("NonGitDir", func(t *testing.T) {
		// t.TempDir() is isolated — no risk of sitting inside an outer checkout.
		if err := validateRef(t.TempDir(), "HEAD"); err == nil {
			t.Error("expected error for non-git directory, got nil")
		}
	})
}
