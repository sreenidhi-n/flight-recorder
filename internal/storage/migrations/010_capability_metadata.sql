-- Migration 010: capability metadata table.
-- Stores name/category/locations for each (repo_id, cap_id) pair.
-- Two writer paths:
--   'scan'    — live pipeline scan (UpsertCapabilityMetadata)
--   'init'    — maybeSeedCRSFromManifest seeding path (INSERT OR IGNORE)
--   'backfill'— this migration, scan-history caps only
-- Init-only caps (firstrun, no SaveScan) are absent here; they land via seeding.
CREATE TABLE IF NOT EXISTS capability_metadata (
    repo_id         INTEGER NOT NULL,
    cap_id          TEXT    NOT NULL,
    name            TEXT    NOT NULL,
    category        TEXT    NOT NULL,
    detection_layer TEXT    NOT NULL,
    confidence      REAL    NOT NULL DEFAULT 1.0,
    locations_json  TEXT,
    last_seen_sha   TEXT,
    metadata_source TEXT    NOT NULL DEFAULT 'scan',
    PRIMARY KEY (repo_id, cap_id)
);

CREATE INDEX IF NOT EXISTS idx_cap_meta_repo ON capability_metadata(repo_id);

-- Backfill from scan history: most recent scan per (repo_id, cap_id).
-- INSERT OR IGNORE: if a live scan already wrote a row, keep it.
WITH ranked AS (
    SELECT
        sr.repo_id,
        json_extract(c.value, '$.id')                        AS cap_id,
        COALESCE(json_extract(c.value, '$.name'), '')        AS name,
        COALESCE(json_extract(c.value, '$.category'), '')    AS category,
        COALESCE(json_extract(c.value, '$.source'), '')      AS detection_layer,
        COALESCE(json_extract(c.value, '$.confidence'), 1.0) AS confidence,
        json_extract(c.value, '$.locations')                 AS locations_json,
        sr.commit_sha                                        AS last_seen_sha,
        ROW_NUMBER() OVER (
            PARTITION BY sr.repo_id, json_extract(c.value, '$.id')
            ORDER BY sr.scanned_at DESC
        ) AS rn
    FROM scan_results sr, json_each(sr.capabilities_json) c
    WHERE json_extract(c.value, '$.id') IS NOT NULL
)
INSERT OR IGNORE INTO capability_metadata
    (repo_id, cap_id, name, category, detection_layer, confidence,
     locations_json, last_seen_sha, metadata_source)
SELECT repo_id, cap_id, name, category, detection_layer, confidence,
       locations_json, last_seen_sha, 'backfill'
FROM ranked
WHERE rn = 1 AND cap_id IS NOT NULL;
