package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/tass-security/tass/internal/mitigation"
	"github.com/tass-security/tass/internal/storage"
	"github.com/tass-security/tass/pkg/errs"
)

func runMitigate(args []string) error {
	fs := flag.NewFlagSet("mitigate", flag.ContinueOnError)
	dbPath := fs.String("db", "tass.db", "path to SQLite database")
	repoID := fs.Int64("repo", 0, "repository ID (required)")
	jsonOut := fs.Bool("json", false, "emit JSON instead of Markdown")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return fmt.Errorf("usage: tass mitigate --repo <id> [--db path] [--json] <capability-id>")
	}
	if *repoID == 0 {
		return fmt.Errorf("--repo is required")
	}
	capID := fs.Arg(0)

	store, err := storage.Open(*dbPath)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer store.Close()

	data, err := mitigation.ForCap(context.Background(), store, *repoID, capID)
	if err != nil {
		if errors.Is(err, errs.ErrCapabilityNotFound) {
			return fmt.Errorf("capability %q not found in capability_metadata for repo %d\n(hint: repo may need a scan first, or the cap ID may not exist)", capID, *repoID)
		}
		return fmt.Errorf("generate mitigation: %w", err)
	}

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(data)
	}

	_, _ = fmt.Fprint(os.Stdout, mitigation.MarkdownFromData(data))
	return nil
}
