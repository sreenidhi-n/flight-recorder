-- 012_scan_kind.sql
-- Adds scan_kind to discriminate baseline scans from PR scans (OQ-19 / D-52).
--
-- 'pr'       - normal PR scan written by the pipeline (existing rows)
-- 'baseline' - firstrun full-repo baseline; not a PR; pr_merged=NULL (D-53)
--
-- DEFAULT 'pr' means every existing SaveScan INSERT is untouched.
-- The partial unique index enforces at most one baseline scan per repo (D-52 / KK-2).

ALTER TABLE scan_results ADD COLUMN scan_kind TEXT NOT NULL DEFAULT 'pr'
    CHECK(scan_kind IN ('pr', 'baseline'));

CREATE UNIQUE INDEX IF NOT EXISTS idx_one_baseline_per_repo
ON scan_results(repo_id) WHERE scan_kind = 'baseline';
