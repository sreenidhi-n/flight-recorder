// Package errs defines sentinel errors shared across all TASS packages.
package errs

import "errors"

// ErrObjectNotFound is returned when a requested file or blob does not exist
// at the specified ref. It covers both git subprocess paths (exit from git-show)
// and GitHub Contents API paths (HTTP 404). Callers may use errors.Is to
// distinguish this from operational errors that must not be silently swallowed.
var ErrObjectNotFound = errors.New("object not found at ref")

// ErrCapabilityNotFound is returned by GetCapabilityByID when no scan row
// contains a capability matching the requested ID.
var ErrCapabilityNotFound = errors.New("capability not found")

// ErrDuplicateIngestSHA is returned by SaveIngestRun when a run with the same
// (repo_id, source, source_file_sha) already exists (D-2 idempotency guard).
var ErrDuplicateIngestSHA = errors.New("ingest run already exists for this scan SHA")
