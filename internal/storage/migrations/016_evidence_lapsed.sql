-- Migration 016: evidence_lapsed_at for lockfile-deletion FFF-1.
-- When a lockfile is removed from a PR, transitive caps that were previously
-- analyzed via that lockfile can no longer be verified as present.
-- evidence_lapsed_at records when coverage was lost; BuildCBOM uses it to
-- surface a note rather than asserting a presence TASS can no longer verify.
ALTER TABLE capability_metadata ADD COLUMN evidence_lapsed_at TEXT;
