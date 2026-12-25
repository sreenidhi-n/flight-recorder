package scanner

import (
	"bufio"
	"bytes"
	"fmt"
	"strings"

	"github.com/tass-security/tass/pkg/contracts"
)

// PoetryLockParser parses poetry.lock (TOML format) without a TOML library.
// All packages are emitted at Confidence 0.70 because they may include transitive
// (indirect) dependencies not explicitly listed in pyproject.toml.
type PoetryLockParser struct{}

// FilePattern returns the filename handled by this parser.
func (p *PoetryLockParser) FilePattern() string { return "poetry.lock" }

// ParseBytes parses poetry.lock content by line-scanning for [[package]] blocks.
// Each block produces one Capability at Confidence 0.70.
func (p *PoetryLockParser) ParseBytes(content []byte) ([]contracts.Capability, error) {
	var caps []contracts.Capability
	var currentName, currentVersion string

	flush := func() {
		if currentName == "" {
			return
		}
		name := strings.ToLower(currentName)
		caps = append(caps, contracts.Capability{
			ID:          "dep:pypi:" + name,
			Name:        currentName,
			Category:    contracts.CatExternalDep,
			Source:      contracts.LayerDependency,
			Location:    contracts.CodeLocation{File: "poetry.lock"},
			Confidence:  0.70,
			RawEvidence: fmt.Sprintf("%s==%s // transitive dependency", currentName, currentVersion),
		})
		currentName, currentVersion = "", ""
	}

	sc := bufio.NewScanner(bytes.NewReader(content))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "[[package]]" {
			flush()
			continue
		}
		if strings.HasPrefix(line, "name = \"") {
			currentName = strings.Trim(strings.TrimPrefix(line, "name = "), "\"")
			continue
		}
		if strings.HasPrefix(line, "version = \"") {
			currentVersion = strings.Trim(strings.TrimPrefix(line, "version = "), "\"")
			continue
		}
	}
	flush() // emit last package

	if err := sc.Err(); err != nil {
		return caps, fmt.Errorf("poetry_lock: scan: %w", err)
	}
	return caps, nil
}
