CREATE TABLE IF NOT EXISTS capability_review_state (
    repo_id          INTEGER NOT NULL,
    cap_id           TEXT    NOT NULL,
    first_seen_at    TEXT    NOT NULL,
    last_seen_at     TEXT    NOT NULL,
    last_seen_sha    TEXT,
    source           TEXT    NOT NULL DEFAULT 'scan',
    last_seen_source TEXT    NOT NULL DEFAULT 'scan',
    PRIMARY KEY (repo_id, cap_id)
);

-- Backfill from scan history. capabilities_json stores the DIFF set, so
-- last_seen_at here is a lower bound. Both source and last_seen_source are
-- 'backfill' to signal this. last_seen_source flips to 'scan' when a real
-- T-4b pipeline scan refreshes the entry.
INSERT INTO capability_review_state
    (repo_id, cap_id, first_seen_at, last_seen_at, source, last_seen_source)
SELECT
    sr.repo_id,
    json_extract(c.value, '$.id'),
    MIN(sr.scanned_at),
    MAX(sr.scanned_at),
    'backfill',
    'backfill'
FROM scan_results sr, json_each(sr.capabilities_json) c
WHERE json_extract(c.value, '$.id') IS NOT NULL
GROUP BY sr.repo_id, json_extract(c.value, '$.id')
ON CONFLICT(repo_id, cap_id) DO NOTHING;
