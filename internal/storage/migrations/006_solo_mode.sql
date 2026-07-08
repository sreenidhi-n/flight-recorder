-- Migration 006: solo mode detection for single-developer installations.
--
-- Tracks whether an installation belongs to a solo developer (one collaborator
-- on the repo) so the UI can route them to /pending instead of /dashboard.

ALTER TABLE installations ADD COLUMN solo_mode BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE installations ADD COLUMN first_scan_at DATETIME;
ALTER TABLE installations ADD COLUMN cold_start_nudge_sent_at DATETIME;
