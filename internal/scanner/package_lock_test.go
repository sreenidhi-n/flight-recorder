package scanner_test

import (
	"strings"
	"testing"

	"github.com/tass-security/tass/internal/scanner"
	"github.com/tass-security/tass/pkg/contracts"
)

func TestPackageLockParser_FilePattern(t *testing.T) {
	p := &scanner.PackageLockParser{}
	if p.FilePattern() != "package-lock.json" {
		t.Errorf("FilePattern: got %q, want %q", p.FilePattern(), "package-lock.json")
	}
}

// TestPackageLockParser_Basic tests parsing a minimal npm v2 package-lock.json.
// Verifies IDs, confidence, category, source, and that root entry "" is skipped.
func TestPackageLockParser_Basic(t *testing.T) {
	content := []byte(`{
  "name": "my-app",
  "version": "1.0.0",
  "lockfileVersion": 2,
  "requires": true,
  "packages": {
    "": {
      "name": "my-app",
      "version": "1.0.0",
      "dependencies": {
        "express": "^4.18.0"
      }
    },
    "node_modules/express": {
      "version": "4.18.2",
      "resolved": "https://registry.npmjs.org/express/-/express-4.18.2.tgz"
    },
    "node_modules/lodash": {
      "version": "4.17.21",
      "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"
    },
    "node_modules/body-parser": {
      "version": "1.20.1",
      "resolved": "https://registry.npmjs.org/body-parser/-/body-parser-1.20.1.tgz"
    }
  }
}`)
	p := &scanner.PackageLockParser{}
	caps, err := p.ParseBytes(content)
	if err != nil {
		t.Fatalf("ParseBytes: %v", err)
	}

	// Root "" must be skipped; 3 node_modules packages expected.
	if len(caps) != 3 {
		t.Fatalf("got %d capabilities, want 3; caps: %v", len(caps), caps)
	}

	ids := make(map[string]bool)
	for _, c := range caps {
		ids[c.ID] = true

		// All should be at Confidence 0.70 (transitive).
		if c.Confidence != 0.70 {
			t.Errorf("%s: Confidence=%f, want 0.70", c.ID, c.Confidence)
		}
		if c.Category != contracts.CatExternalDep {
			t.Errorf("%s: Category=%q, want external_dependency", c.ID, c.Category)
		}
		if c.Source != contracts.LayerDependency {
			t.Errorf("%s: Source=%q, want layer0_dependency", c.ID, c.Source)
		}
		if c.Location.File != "package-lock.json" {
			t.Errorf("%s: Location.File=%q, want package-lock.json", c.ID, c.Location.File)
		}
		if !strings.Contains(c.RawEvidence, "transitive dependency") {
			t.Errorf("%s: RawEvidence=%q should contain 'transitive dependency'", c.ID, c.RawEvidence)
		}
	}

	for _, want := range []string{
		"dep:npm:express",
		"dep:npm:lodash",
		"dep:npm:body-parser",
	} {
		if !ids[want] {
			t.Errorf("missing cap %q; got: %v", want, ids)
		}
	}
}

// TestPackageLockParser_ScopedPackage verifies scoped packages (@scope/pkg) are correctly named.
func TestPackageLockParser_ScopedPackage(t *testing.T) {
	content := []byte(`{
  "lockfileVersion": 2,
  "packages": {
    "": {},
    "node_modules/@aws-sdk/client-s3": {
      "version": "3.400.0"
    }
  }
}`)
	p := &scanner.PackageLockParser{}
	caps, err := p.ParseBytes(content)
	if err != nil {
		t.Fatalf("ParseBytes: %v", err)
	}
	if len(caps) != 1 {
		t.Fatalf("got %d caps, want 1", len(caps))
	}
	if caps[0].ID != "dep:npm:@aws-sdk/client-s3" {
		t.Errorf("ID: got %q, want dep:npm:@aws-sdk/client-s3", caps[0].ID)
	}
	if caps[0].Name != "@aws-sdk/client-s3" {
		t.Errorf("Name: got %q, want @aws-sdk/client-s3", caps[0].Name)
	}
}

// TestPackageLockParser_NestedDep verifies that nested node_modules paths use the last segment.
func TestPackageLockParser_NestedDep(t *testing.T) {
	content := []byte(`{
  "lockfileVersion": 2,
  "packages": {
    "": {},
    "node_modules/a/node_modules/b": {
      "version": "1.0.0"
    }
  }
}`)
	p := &scanner.PackageLockParser{}
	caps, err := p.ParseBytes(content)
	if err != nil {
		t.Fatalf("ParseBytes: %v", err)
	}
	if len(caps) != 1 {
		t.Fatalf("got %d caps, want 1", len(caps))
	}
	if caps[0].ID != "dep:npm:b" {
		t.Errorf("ID: got %q, want dep:npm:b", caps[0].ID)
	}
}

// TestPackageLockParser_SkipsRootEntry verifies the root "" key is always skipped.
func TestPackageLockParser_SkipsRootEntry(t *testing.T) {
	content := []byte(`{
  "lockfileVersion": 2,
  "packages": {
    "": {
      "version": "1.0.0",
      "name": "root-app"
    }
  }
}`)
	p := &scanner.PackageLockParser{}
	caps, err := p.ParseBytes(content)
	if err != nil {
		t.Fatalf("ParseBytes: %v", err)
	}
	if len(caps) != 0 {
		t.Errorf("got %d caps, want 0 (root entry should be skipped)", len(caps))
	}
}

// TestPackageLockParser_Empty verifies an empty packages map returns zero capabilities.
func TestPackageLockParser_Empty(t *testing.T) {
	content := []byte(`{"lockfileVersion": 2, "packages": {}}`)
	p := &scanner.PackageLockParser{}
	caps, err := p.ParseBytes(content)
	if err != nil {
		t.Fatalf("ParseBytes: %v", err)
	}
	if len(caps) != 0 {
		t.Errorf("got %d caps, want 0", len(caps))
	}
}

// TestPackageLockParser_RawEvidence verifies the raw evidence format includes name@version.
func TestPackageLockParser_RawEvidence(t *testing.T) {
	content := []byte(`{
  "lockfileVersion": 2,
  "packages": {
    "node_modules/axios": {"version": "1.5.0"}
  }
}`)
	p := &scanner.PackageLockParser{}
	caps, err := p.ParseBytes(content)
	if err != nil {
		t.Fatalf("ParseBytes: %v", err)
	}
	if len(caps) != 1 {
		t.Fatalf("got %d caps, want 1", len(caps))
	}
	want := "axios@1.5.0"
	if !strings.HasPrefix(caps[0].RawEvidence, want) {
		t.Errorf("RawEvidence: got %q, want prefix %q", caps[0].RawEvidence, want)
	}
}
