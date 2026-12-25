# Decision Log — Conflicts & Verification Gaps

Items I could not resolve by reading `docs/decision-log.md` alone. Updated 2026-09-04 after verification passes.

Two classes remain open: **log-internal conflicts** (stale references / OQ entries overtaken by later work — Section A, awaiting bookkeeping) and **deferred cosmetic checks** (Section C, batched for later).

Sections B and D (previously "implementation status unknown") have been resolved and are recorded at the end for the audit trail.

---

## A. Log-internal conflicts and stale references (awaiting decisions from user)

### A-1 · OQ-3 (transitive dep coverage) reads as deferred, but T-3 shipped it
OQ-3 says *"Deferred out of T-3 deliberately"* but T-3 has merged with `poetry.lock` + `package-lock.json` parsing and `GapTransitiveUnanalyzed` on absence (D-72–D-76). Should OQ-3 be marked closed, or does "proper coverage" still mean resolver-based full-tree resolution when no lockfile exists?

### A-2 · D-11 is annotated *pending T-8* but T-8 is merged
D-11 carries `*pending T-8*` in its heading. T-8 merged (D-67–D-70). The prohibition in D-11 (don't template `.scm` from config) is still current and referenced by D-67. Confirm the pending marker should be dropped.

### A-3 · T-14 (parent) is neither in the task table nor explicitly retired
Changelog 2026-07-24 says *"OQ-15 promoted to T-14."* Task table lists T-14a (✅), T-14b (✅), T-14c (⬜). D-55 references "T-14 scope" for `--refresh-baseline` split-brain. Should D-55 now say "T-14c scope"?

### A-4 · OQ-15 promotion path is unclear
OQ-15 does not appear in §5 (jumps OQ-14 → OQ-16). If it was promoted to T-14, the OQ entry should still exist marked closed.

### A-5 · **NOT bookkeeping — real reliability caveat, now written into invariants.md**
T-9 does not include the periodic full-repo CRS pass OQ-13 anticipated. `reverted_present` fires only on touched files. Added as an explicit caveat to `invariants.md` under "Product surface" (with OQ-13 citation). Decide whether to also open this as a ticket or leave as a documented limitation.

### A-6 · OQ-16 (missed `pull_request.closed` webhook) vs D-46's sync merge snapshot
D-46's sync guarantee only helps *inside* the close handler; a missed webhook still leaves `pr_merged = 0` permanently. OQ-16 remains architecturally coherent; ordering label ("after T-7") is now well behind current work. Still open?

### A-7 · OQ-8 (`nil, nil` sweep) — no closure signal
No changelog entry claims the whole-repo sweep was done. D-19 has recurred as a principle five times, suggesting the sweep never landed. Confirm still parked, or link the audit.

---

## B. Verified (2026-09-04) — HOLDS

All three suspected regression-prone assertions confirmed against source. No code changes needed.

| ID | Assertion | Verdict | Evidence |
|---|---|---|---|
| **B-4** | `BuildCBOM` reads no `manifest_history` [D-48, X-8] | HOLDS | `internal/server/cbom.go:37` documents the invariant in a comment; call chain uses `GetMergedDecisionsByRepo`, `GetKnownCapIDs`, `GetUnreviewedMergedCapIDs`, `GetCoverageGapsByLatestMergedScan`, `GetBaselineCoverageGaps`, `GetRepoFirstScan`, `GetCapabilityMetadata`, `GetCRSByCaps` — no `manifest_history` read |
| **B-7** | `GetUnreviewedMergedCapIDs` excludes both `init` AND `lockfile_introduction` [D-50 as widened by D-75] | HOLDS | `internal/storage/storage.go:3196-3199` uses `baselineSourcesSQL` (defined line 38 as `(source = 'init' OR source = 'lockfile_introduction')`); `GetUnreviewedMergedCountByInstallation` (line 1575) same |
| **B-9** | Pending baseline row is written synchronously BEFORE async goroutine dispatch [D-64, TT-1] | HOLDS | `internal/github/firstrun.go:91-102` calls `SaveBaselineScan` inside `SetupRepo`, returns; `internal/github/handler.go:213-217` runs `SetupRepo` first, only then calls `DispatchBaseline` (which spawns the goroutine) |

**Not a live bug.** The suspected B-7 under-counting bug is not present — the `NOT IN` clause was widened when D-75 landed.

---

## D. Converted to tests (2026-09-04) — guarded going forward

Four claims that were easy to regress are now enforced by tests. Any future drift fails CI.

| ID | Assertion | Test | Result |
|---|---|---|---|
| **B-1** | `contract_violation` absent from `block_on` schema enum [D-27] | `cmd/tass/schema_enum_test.go` → `TestContractSchema_BlockOnEnum_D27` | PASS |
| **B-2** | `commitManifest` deleted; `ManifestCommitted` fully renamed to `ManifestSnapshotted` [D-44] | `internal/invariants/rename_gone_test.go` → `TestNoRemnantsOf_CommitManifest_And_ManifestCommitted_D44` | PASS |
| **B-3** | `scannableExts` (`firstrun.go`) equals `extToLang` keys (`scanner.go`), minus `unsupportedLangExts` [D-61] | `internal/invariants/scannable_exts_parity_test.go` → `TestScannableExts_MatchesExtToLang_D61` | PASS |
| **B-6** | `SweepStaleBaselines` uses SQLite datetime format (space separator, not RFC3339 'T') [D-65] | `internal/invariants/sweep_datetime_format_test.go` → `TestSweepStaleBaselines_UsesSQLiteDatetimeFormat_D65` | PASS |

New package `internal/invariants` contains test-only files. No non-test code was modified.

---

## C. Deferred to next cosmetic pass

Low-priority verification, batched.

- **B-5** · D-56 STALE fixes (`verifier.go:87` error string, `GetStats` doc comment) — trivial to inspect
- **B-8** · T-10 golden files existence
- **B-10** · Tier 1 governance UI (D-78) template inspection — icon + label + sort order
