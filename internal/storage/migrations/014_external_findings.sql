-- Migration 014: T-11 external security findings (tass ingest claude-security).
-- Three buckets (PP-2): matched | unmatched | no_hint — never collapsed.
-- Disposition model (OO-3 Option A / D-57): same two-axis expiry as unanalyzed_dispositions.

CREATE TABLE IF NOT EXISTS ingest_runs (
    id               TEXT    PRIMARY KEY,
    repo_id          INTEGER NOT NULL REFERENCES repositories(id),
    source           TEXT    NOT NULL DEFAULT 'claude-security',
    source_file_sha  TEXT    NOT NULL DEFAULT '',  -- CLAUDE-SECURITY-REVISION-<sha> tag (D-2)
    parsed_count     INTEGER NOT NULL DEFAULT 0,
    matched_count    INTEGER NOT NULL DEFAULT 0,
    unmatched_count  INTEGER NOT NULL DEFAULT 0,
    no_hint_count    INTEGER NOT NULL DEFAULT 0,
    run_by           TEXT    NOT NULL DEFAULT '',
    run_at           TEXT    NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ingest_runs_repo
    ON ingest_runs(repo_id, run_at DESC);

-- Idempotency guard: re-ingesting the same scan SHA for the same repo+source is rejected (D-2).
CREATE UNIQUE INDEX IF NOT EXISTS idx_ingest_runs_sha
    ON ingest_runs(repo_id, source, source_file_sha)
    WHERE source_file_sha != '';

CREATE TABLE IF NOT EXISTS external_findings (
    id               TEXT    PRIMARY KEY,
    run_id           TEXT    NOT NULL REFERENCES ingest_runs(id),
    repo_id          INTEGER NOT NULL REFERENCES repositories(id),
    source           TEXT    NOT NULL DEFAULT 'claude-security',
    source_file_sha  TEXT    NOT NULL DEFAULT '',
    finding_id       TEXT    NOT NULL,        -- original ID from the scanner, e.g. "F1"
    title            TEXT    NOT NULL,
    file             TEXT    NOT NULL DEFAULT '',
    line             INTEGER NOT NULL DEFAULT 0,
    severity         TEXT    NOT NULL CHECK(severity IN ('HIGH','MEDIUM','LOW')),
    confidence       TEXT    NOT NULL CHECK(confidence IN ('low','medium','high')),
    category         TEXT    NOT NULL DEFAULT '',
    cwe_id           TEXT,
    description      TEXT    NOT NULL DEFAULT '',
    exploit_scenario TEXT    NOT NULL DEFAULT '',
    recommendation   TEXT    NOT NULL DEFAULT '',
    snippet          TEXT    NOT NULL DEFAULT '',
    symbol           TEXT    NOT NULL DEFAULT '',
    -- PP-2: three distinct buckets. no_hint never inflates unmatched.
    bucket           TEXT    NOT NULL CHECK(bucket IN ('matched','unmatched','no_hint')),
    matched_cap_id   TEXT    NOT NULL DEFAULT '',  -- empty for unmatched/no_hint
    match_confidence TEXT    NOT NULL DEFAULT '',  -- 'exact' | 'proximity' | ''
    category_mismatch INTEGER NOT NULL DEFAULT 0,
    ingested_at      TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
    ingested_by      TEXT    NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_ef_repo
    ON external_findings(repo_id, source_file_sha);
CREATE INDEX IF NOT EXISTS idx_ef_cap
    ON external_findings(matched_cap_id)
    WHERE matched_cap_id != '';
CREATE INDEX IF NOT EXISTS idx_ef_bucket
    ON external_findings(repo_id, bucket);

-- Disposition table (OO-3 Option A): append-only, same D-57 expiry axes as unanalyzed_dispositions.
-- Volume spike (10× anchor) expires all dispositions.
-- Code change (known_set_sha mismatch) expires investigated/benign/ticketed but NOT false_positive.
-- No UPDATE, no DELETE ever.
CREATE TABLE IF NOT EXISTS external_finding_dispositions (
    id                TEXT    PRIMARY KEY,
    finding_id        TEXT    NOT NULL REFERENCES external_findings(id),
    repo_id           INTEGER NOT NULL REFERENCES repositories(id),
    disposition       TEXT    NOT NULL CHECK(disposition IN (
                          'investigated','benign','false_positive','ticketed'
                      )),
    note              TEXT    NOT NULL DEFAULT '',
    known_set_sha     TEXT    NOT NULL DEFAULT '',
    hit_count_at_time INTEGER NOT NULL DEFAULT 0,
    recorded_by       TEXT    NOT NULL,
    recorded_at       TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
);

CREATE INDEX IF NOT EXISTS idx_efd_finding
    ON external_finding_dispositions(finding_id, recorded_at DESC);
CREATE INDEX IF NOT EXISTS idx_efd_repo
    ON external_finding_dispositions(repo_id, recorded_at DESC);
