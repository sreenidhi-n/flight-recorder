package scanner

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/tass-security/tass/pkg/contracts"
)

// PackageLockParser parses npm v2+ package-lock.json files.
// All packages (excluding the root "") are emitted at Confidence 0.70 because
// the packages map includes transitive (indirect) dependencies.
type PackageLockParser struct{}

// FilePattern returns the filename handled by this parser.
func (p *PackageLockParser) FilePattern() string { return "package-lock.json" }

// packageLockFile is the minimal schema needed from package-lock.json v2+.
type packageLockFile struct {
	LockfileVersion int                          `json:"lockfileVersion"`
	Packages        map[string]packageLockEntry  `json:"packages"`
}

type packageLockEntry struct {
	Version string `json:"version"`
}

// ParseBytes parses package-lock.json content and returns one Capability per
// non-root package entry (keys starting with "node_modules/").
func (p *PackageLockParser) ParseBytes(content []byte) ([]contracts.Capability, error) {
	var lockfile packageLockFile
	if err := json.Unmarshal(content, &lockfile); err != nil {
		return nil, fmt.Errorf("package_lock: unmarshal: %w", err)
	}

	var caps []contracts.Capability
	for key, entry := range lockfile.Packages {
		if key == "" {
			continue // root package
		}
		// Extract package name: last segment after "node_modules/"
		name := packageLockName(key)
		if name == "" {
			continue
		}
		caps = append(caps, contracts.Capability{
			ID:          "dep:npm:" + name,
			Name:        name,
			Category:    contracts.CatExternalDep,
			Source:      contracts.LayerDependency,
			Location:    contracts.CodeLocation{File: "package-lock.json"},
			Confidence:  0.70,
			RawEvidence: fmt.Sprintf("%s@%s // transitive dependency", name, entry.Version),
		})
	}
	return caps, nil
}

// packageLockName extracts the package name from a node_modules/ key.
// For scoped packages like "node_modules/@scope/pkg", the name is "@scope/pkg".
// For nested deps like "node_modules/a/node_modules/b", the name is "b".
func packageLockName(key string) string {
	const prefix = "node_modules/"
	idx := strings.LastIndex(key, prefix)
	if idx < 0 {
		return ""
	}
	return key[idx+len(prefix):]
}
