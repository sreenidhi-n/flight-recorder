-- Migration 013: T-9 Layer 2 reconciliation tables.

-- Add endpoints_json to capability_metadata for explicit two-pass match (AP-5 / LL-4).
-- Empty = pre-T-9 cap; scraper fallback applies. No backfill needed: empty is the correct
-- "unpopulated" state for existing rows (D-57 empty-field checklist).
ALTER TABLE capability_metadata ADD COLUMN endpoints_json TEXT;

-- reconciliation_runs: one row per `tass reconcile` invocation.
CREATE TABLE IF NOT EXISTS reconciliation_runs (
    id              TEXT    PRIMARY KEY,
    repo_id         INTEGER NOT NULL REFERENCES repositories(id),
    run_at          TEXT    NOT NULL,     -- RFC3339 UTC
    log_file        TEXT    NOT NULL DEFAULT '',
    observation_sha TEXT    NOT NULL DEFAULT '',  -- SHA-256 of raw input log file (LL-2)
    parsed_records  INTEGER NOT NULL DEFAULT 0,
    unique_ips      INTEGER NOT NULL DEFAULT 0,
    run_by          TEXT    NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_reconciliation_runs_repo
    ON reconciliation_runs(repo_id, run_at DESC);

-- reconciliation_findings: one row per (run × endpoint × finding_type).
-- Stored for full audit trail even when a disposition suppresses the signal.
CREATE TABLE IF NOT EXISTS reconciliation_findings (
    id               TEXT    PRIMARY KEY,
    run_id           TEXT    NOT NULL REFERENCES reconciliation_runs(id),
    repo_id          INTEGER NOT NULL REFERENCES repositories(id),
    finding_type     TEXT    NOT NULL CHECK(finding_type IN (
                         'authorized_reach',
                         'unreviewed_reach',
                         'unauthorized_reach',
                         'unanalyzed_reach'
                     )),
    -- observed endpoint
    ip               TEXT    NOT NULL,
    hostname         TEXT    NOT NULL DEFAULT '',
    port             INTEGER NOT NULL DEFAULT 0,
    hit_count        INTEGER NOT NULL DEFAULT 0,
    dns_failed       INTEGER NOT NULL DEFAULT 0,   -- 1 if DNS resolution failed
    cluster_key      TEXT    NOT NULL DEFAULT '',  -- unresolved:{port} for dns_failed (MM-2)
    -- match info (populated for authorized/unreviewed/unauthorized findings)
    matched_cap_id   TEXT    NOT NULL DEFAULT '',
    matched_pattern  TEXT    NOT NULL DEFAULT '',
    match_confidence TEXT    NOT NULL DEFAULT ''   -- 'explicit' | 'scraped' | '' (LL-4)
);

CREATE INDEX IF NOT EXISTS idx_reconciliation_findings_run
    ON reconciliation_findings(run_id);
CREATE INDEX IF NOT EXISTS idx_reconciliation_findings_type
    ON reconciliation_findings(repo_id, finding_type);

-- unanalyzed_endpoint_state: stable identity for unanalyzed_reach endpoints.
-- Never deleted (NN-3) — dispositions FK to this table, deletion orphans audit trail.
CREATE TABLE IF NOT EXISTS unanalyzed_endpoint_state (
    id              TEXT    PRIMARY KEY,
    repo_id         INTEGER NOT NULL REFERENCES repositories(id),
    ip              TEXT    NOT NULL,
    port            INTEGER NOT NULL DEFAULT 0,
    cluster_key     TEXT    NOT NULL DEFAULT '',  -- unresolved:{port} for dns_failed (MM-2)
    first_seen_at   TEXT    NOT NULL,             -- RFC3339 UTC
    last_seen_at    TEXT    NOT NULL,             -- RFC3339 UTC
    last_seen_run   TEXT    NOT NULL REFERENCES reconciliation_runs(id),
    -- Anchor for disposition expiry (MM-1 / NN-1 / NN-2):
    -- At the time the latest benign/ticketed/false_positive disposition was recorded,
    -- what was the known cap set SHA and the hit count?
    disposed_known_set_sha  TEXT    NOT NULL DEFAULT '',
    disposed_hit_count      INTEGER NOT NULL DEFAULT 0
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_unanalyzed_ep_identity
    ON unanalyzed_endpoint_state(repo_id, ip, port);
CREATE INDEX IF NOT EXISTS idx_unanalyzed_ep_cluster
    ON unanalyzed_endpoint_state(repo_id, cluster_key);

-- unanalyzed_dispositions: append-only operator investigation record (MM-3 / D-36).
-- No UPDATE, no DELETE ever. Latest disposition per endpoint = MAX(recorded_at).
-- Requires authenticated session; recorded_by is server-resolved (D-36 / MM-3).
CREATE TABLE IF NOT EXISTS unanalyzed_dispositions (
    id                TEXT    PRIMARY KEY,
    endpoint_state_id TEXT    NOT NULL REFERENCES unanalyzed_endpoint_state(id),
    repo_id           INTEGER NOT NULL REFERENCES repositories(id),
    disposition       TEXT    NOT NULL CHECK(disposition IN (
                          'benign',
                          'ticketed',
                          'false_positive'
                      )),
    ticket_ref        TEXT    NOT NULL DEFAULT '',  -- issue/ticket URL or ID
    note              TEXT    NOT NULL DEFAULT '',
    recorded_by       TEXT    NOT NULL,             -- server-resolved GitHub login
    recorded_at       TEXT    NOT NULL,             -- RFC3339 UTC
    -- Observed state binding (MM-1 / NN-1): snapshot at decision time.
    -- Volume spike (10x frozen anchor) expires all dispositions (NN-1).
    -- Code change (known_set_sha mismatch) expires benign+ticketed but NOT false_positive (NN-2).
    known_set_sha     TEXT    NOT NULL DEFAULT '',
    hit_count_at_time INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_unanalyzed_dispositions_endpoint
    ON unanalyzed_dispositions(endpoint_state_id, recorded_at DESC);
CREATE INDEX IF NOT EXISTS idx_unanalyzed_dispositions_repo
    ON unanalyzed_dispositions(repo_id, recorded_at DESC);
