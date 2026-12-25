package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"

	"github.com/tass-security/tass/internal/server"
	"github.com/tass-security/tass/internal/storage"
	"gopkg.in/yaml.v3"
)

func runExportCBOM(args []string) error {
	var repoFullName, dbPath, format string
	dbPath = "tass.db"
	format = "json"

	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--repo":
			if i+1 >= len(args) {
				return fmt.Errorf("--repo requires a value (owner/repo)")
			}
			i++
			repoFullName = args[i]
		case "--db":
			if i+1 >= len(args) {
				return fmt.Errorf("--db requires a value")
			}
			i++
			dbPath = args[i]
		case "--format":
			if i+1 >= len(args) {
				return fmt.Errorf("--format requires json or yaml")
			}
			i++
			format = args[i]
		case "--help", "-h":
			fmt.Fprintf(os.Stderr, "Usage: tass export-cbom --repo owner/repo [--db tass.db] [--format json|yaml]\n\n")
			fmt.Fprintf(os.Stderr, "Exports the Capability Bill of Materials for a repository to stdout.\n")
			fmt.Fprintf(os.Stderr, "Derived live from SQLite state; never reads the committed manifest file.\n")
			return nil
		}
	}

	if repoFullName == "" {
		return fmt.Errorf("--repo is required (e.g. --repo owner/repo)")
	}
	if format != "json" && format != "yaml" {
		return fmt.Errorf("--format must be json or yaml, got %q", format)
	}

	store, err := storage.Open(dbPath)
	if err != nil {
		return fmt.Errorf("export-cbom: open storage: %w", err)
	}
	defer store.Close()

	ctx := context.Background()
	repoRec, err := store.FindRepoByName(ctx, repoFullName)
	if err != nil || repoRec == nil {
		return fmt.Errorf("export-cbom: repository %q not found in %s", repoFullName, dbPath)
	}

	cbom, err := server.BuildCBOM(ctx, store, repoRec.ID, repoRec.FullName)
	if err != nil {
		return fmt.Errorf("export-cbom: %w", err)
	}

	switch format {
	case "yaml":
		enc := yaml.NewEncoder(os.Stdout)
		enc.SetIndent(2)
		if err := enc.Encode(cbom); err != nil {
			return fmt.Errorf("export-cbom: yaml encode: %w", err)
		}
	default:
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(cbom); err != nil {
			return fmt.Errorf("export-cbom: json encode: %w", err)
		}
	}
	return nil
}
