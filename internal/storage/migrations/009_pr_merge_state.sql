-- Migration 009: track PR merge state on scan_results.
-- NULL = pre-T-15 (unknown/legacy, treated as merged).
-- 0    = open (set by pipeline on INSERT).
-- 1    = merged (set when pull_request.closed merged:true arrives).
-- Policy: pr_merged IS NULL OR pr_merged = 1 means "counts as merged."
ALTER TABLE scan_results ADD COLUMN pr_merged INTEGER;
