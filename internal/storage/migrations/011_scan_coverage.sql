-- 011_scan_coverage.sql
-- Persists two previously in-memory datasets:
--   coverage_gaps: files TASS could not scan in a given PR (OQ-7, D-20)
--   scan_capability_ids: the novel diff-set cap IDs per scan, normalised out
--     of capabilities_json so they can be queried without blob scanning (FF-2)

CREATE TABLE IF NOT EXISTS coverage_gaps (
    id       TEXT NOT NULL PRIMARY KEY,
    scan_id  TEXT NOT NULL REFERENCES scan_results(id),
    path     TEXT NOT NULL,
    ref      TEXT NOT NULL,
    reason   TEXT NOT NULL,
    kind     TEXT NOT NULL  -- 'not_scanned' | 'not_compared' | 'stale_sha'
);

CREATE INDEX IF NOT EXISTS idx_coverage_gaps_scan ON coverage_gaps(scan_id);

CREATE TABLE IF NOT EXISTS scan_capability_ids (
    scan_id TEXT NOT NULL REFERENCES scan_results(id),
    cap_id  TEXT NOT NULL,
    PRIMARY KEY (scan_id, cap_id)
);

-- Note: scan_capability_ids is not backfilled from capabilities_json.
-- Pre-migration scans will not appear in GetUnreviewedMergedCapIDs.
-- Only scans recorded after this migration are queryable for unreviewed_merged.
