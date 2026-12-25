package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/tass-security/tass/internal/mitigation"
	"github.com/tass-security/tass/internal/storage"
	"github.com/tass-security/tass/pkg/errs"
)

func runFuzzStub(args []string) error {
	fs := flag.NewFlagSet("fuzz-stub", flag.ContinueOnError)
	dbPath := fs.String("db", "tass.db", "path to SQLite database")
	at := fs.String("at", "", "commit SHA to search within (default: most recent scan)")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return fmt.Errorf("usage: tass fuzz-stub [--db path] [--at <sha>] <capability-id>")
	}
	capID := fs.Arg(0)

	store, err := storage.Open(*dbPath)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer store.Close()

	cap, err := store.GetCapabilityByID(context.Background(), capID, *at)
	if err != nil {
		if errors.Is(err, errs.ErrCapabilityNotFound) {
			return fmt.Errorf("capability %q not found%s", capID, atHint(*at))
		}
		return fmt.Errorf("lookup capability: %w", err)
	}

	stub, err := mitigation.ValidateFuzzStub(mitigation.GenerateFuzzStub(*cap))
	if err != nil {
		return fmt.Errorf("generate fuzz stub: %w", err)
	}
	if stub == "" {
		return fmt.Errorf("capability %q (category %q) does not require a fuzz stub", capID, cap.Category)
	}

	_, _ = fmt.Fprint(os.Stdout, stub)
	return nil
}

func atHint(at string) string {
	if at != "" {
		return fmt.Sprintf(" at SHA %s", at)
	}
	return " in any scan"
}
