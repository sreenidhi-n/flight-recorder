-- Migration 015: T-14b async baseline lifecycle.
-- last_progress_at: bumped by the baseline goroutine each file batch.
-- NULL = not yet claimed. NOT NULL = goroutine running (or ran).
-- Stale detection: status='pending' AND last_progress_at IS NOT NULL AND last_progress_at < NOW()-N.
-- No new status value needed: status='pending' encodes both "waiting" and "in_progress"
-- discriminated by last_progress_at IS NULL vs IS NOT NULL.
ALTER TABLE scan_results ADD COLUMN last_progress_at DATETIME;
