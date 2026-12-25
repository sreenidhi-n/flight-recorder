-- 007_base_cap_cache.sql
-- Immutable cache for base-branch capability ID sets (T-2 / J-1).
--
-- Key: (repo_id, base_sha, path, rules_hash) — all four must match.
-- rules_hash invalidates entries when the loaded rule set changes (D-26).
-- Content is a newline-joined sorted list of capability IDs — not file bytes.
-- This keeps the table small (ID strings, not source BLOBs) and avoids the
-- SQLite VACUUM problem that afflicts content-blob caches (J-1).
--
-- TTL: cached_at drives a startup sweep (DELETE WHERE cached_at < now - 30d).
-- Content is immutable, so no UPDATE path exists — INSERT OR IGNORE only.

CREATE TABLE IF NOT EXISTS base_cap_cache (
    repo_id    INTEGER NOT NULL,
    base_sha   TEXT    NOT NULL,
    path       TEXT    NOT NULL,
    rules_hash TEXT    NOT NULL,
    cap_ids    TEXT    NOT NULL, -- newline-joined sorted capability IDs; "" = no caps
    cached_at  DATETIME NOT NULL DEFAULT (datetime('now')),
    PRIMARY KEY (repo_id, base_sha, path, rules_hash)
);
