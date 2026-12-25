# TASS — Architectural Invariants

Projection of current state from `docs/decision-log.md`. Present-tense only. Each entry cites the decision IDs it derives from. Superseded IDs, where marked, appear in parentheses. This file is the do-not-relitigate list; it is not history and it is not strategy — see `positioning.md` for strategic bets and the decision log for the arguments.

## Gating

- Exactly two things can gate a PR merge: **contract violation** (unconditional) and **novel capability** (opt-in via `enforcement.block_on: [novel_capability]`, default OFF). Nothing else gates. [D-79, D-6, D-27]
- `contract_violation` is absent from the `block_on` schema enum precisely so it cannot be opted out. [D-27]
- Priority in `determineConclusion`: operational failure → contract violation → opt-in novel gate → success. First match wins. [D-79]
- Operational conclusions (`ConclusionFailure` from stale SHA or coverage threshold) are re-run failures, not policy gates. [D-79, D-25]

## Product surface

- TASS holds `contents: read` and never writes to a customer repo; CBOM is exported on demand via CLI/API. [D-7]
- Dynamic Red-Team check deleted; `GenerateFuzzStub` survives on-demand as `tass fuzz-stub <id>` / `GET /api/v1/fuzz-stub/{id}`. [D-8]
- AI-signature detection deleted. [D-9]
- Mitigation is on-demand for any confirmed cap via `ForCap`; `--at` dropped for v1 (no per-SHA metadata history). [D-71]
- CBOM export derives live from the SQLite union — never reads `manifest_history`. [D-48, X-8]
- CBOM five-state model: `confirmed`, `reverted_not_observed`, `reverted_present`, `baselined_unreviewed`, `unreviewed_merged`. [D-49]
- One cap resolves to exactly one CBOM state; overlap resolves to `baselined_unreviewed`. [D-50]
- Backfilled reverts route to `reverted_not_observed` with a distinct backfill note; ambiguity degrades to stated uncertainty, not the reassuring state. [D-51]
- Signal suppressions (`unanalyzed_dispositions`) expire on 10× volume spike (all kinds) or code change (`benign`, `ticketed` only — `false_positive` skips the code-change axis). [D-57]
- **Reliability caveat on `reverted_present`:** PR scans are diff-scoped, so CRS `last_seen_at` is refreshed only for touched files. A capability in an untouched file will not surface as `reverted_present` until someone happens to touch that file. Detection is opportunistic, not periodic. (OQ-13 — no periodic full-repo CRS pass shipped in T-9.) [D-33, OQ-13]

## LLM classification

- Two-pass detection: `ClassifyLLMCaps` (URL literals via `llm_http_client.scm` + Go filter) and `ClassifyWrapperDeps` (Layer 0 dep name match against `internal_llm_wrappers`). Both run against `Capabilities` and `AllHeadCapabilities`. [D-67]
- Contract fields: `llm_egress` (hostname globs) and `internal_llm_wrappers` (`[]{module, gateway}`). Classification lives in Go, never in `.scm`. [D-11, D-67]
- Contract changes affect the next scan only; historical caps in `capability_metadata` are unchanged. [D-68]
- Firstrun scans with a nil contract → only the 12 built-in providers match; internal-gateway repos silently show zero `llm_execution` caps. Disclosure mechanism deferred to OQ-24. [D-69]
- T-9 wrapper reconciliation is two-tier: gateway declared → explicit endpoint match; gateway undeclared → `wrapper_gateway_undeclared` (informational, does not write to `unanalyzed_endpoint_state`). [D-70]

## Scanner and pipeline

- `novel = caps(HEAD) − caps(BASE) − caps(manifest)`; base subtraction runs inside `ScanRemote`, not after `manifest.Diff`. [D-22]
- Renamed files: base fetched at `PreviousFilename`, result keyed by `Filename`. [D-23]
- `CoverageGap.Kind` splits `not_scanned` (real coverage loss) from `not_compared` (base unavailable, conservative). Operational failure threshold counts `not_scanned` only. [D-24, D-25]
- Coverage gaps are disclosed in scan output (PR comment, check summary, CBOM), not just logged. [D-20]
- `rules_hash` (16-char sha256 of sorted rule content) keys the base cap cache so deploys with updated rules invalidate stale entries. [D-26]
- `Endpoints []string` on `ManifestEntry` / `Capability` is the AP-5 fix; evidence-field scraping rejected. [D-12]
- `ExtractNetworkEndpoints` includes `CatLLMExecution` caps in Pass 1 (explicit endpoints only); Pass 2 scraper is skipped for LLM caps (module paths ≠ hostnames). [D-70]

## Error handling

- `ErrObjectNotFound` lives in `pkg/errs`; the message is git-agnostic (also serves Contents API 404s). [D-21]
- Ref validation uses elimination (`git cat-file -e <ref>^{commit}`) plus `LC_ALL=C`; stderr string matching rejected. [D-13, D-15]
- Only `*exec.ExitError` maps to `ErrObjectNotFound`; other error types propagate unwrapped. [D-14]
- `ScanDiff` aborts on invalid base ref. `ErrObjectNotFound` logs at Debug at the call site; other errors at Warn. [D-16, D-17]
- `gitShowFile` is base-ref only; HEAD content is `os.ReadFile`, implicitly validated by `gitChangedFiles`. Fragility documented; must be re-checked if `ScanDiff`'s call signature changes. [D-18]
- **General principle:** a failure must never default to "absent." Classify failures at the point of origin. [D-19]

## State model — general principles

- Store observations; derive judgments (statuses, classifications, states) at read time. [D-30]
- Filters compose invisibly: when adding a consumer of an existing data flow, trace upstream removals. Write-side tests are necessary, not sufficient — verify the read path end-to-end. [D-41]
- Widening a data source has the same silent hazard as narrowing it; audit consumers for cases they were previously never exposed to. [D-47]
- Sync invariants must be explicitly reconstructed when work moves async. [D-66]
- Absence of data is "unmeasured," not "absent"; a set difference is only meaningful when the base set was actually measured. [D-77]

## Manifest / decisions / metadata

- `manifest.Diff` derives the known set from SQLite: `GetKnownCapIDs` = confirmed decisions on merged PRs UNION `source='init'` CRS rows. No fetch of `tass.manifest.yaml` from the repo. [D-37]
- Decisions count only when their PR merged. [D-38]
- `pr_merged` is three-state: `NULL` (pre-T-15 unknown), `0` (open), `1` (merged); filter is `IS NULL OR = 1`. [D-39]
- `commitManifest` is deleted. `buildManifestSnapshot` reconstructs from the SQLite union with deterministic double-sort (entries and locations within each entry) and hands to `SaveManifestSnapshot`. The result field is `ManifestSnapshotted`, not `ManifestCommitted`. [D-44, D-40]
- Snapshot precedence: current-cycle decision > merged historical decision > init baseline > detected-but-undecided (→ `auto_detected`). Fourth branch is load-bearing post-T-4. [D-45]
- `BuildMergeSnapshot` runs synchronously in the `pull_request.closed` handler after `UpdateScanMerged`, in the same goroutine, using the handler `ctx`. Do NOT re-async without a `scan_id`-keyed queue (would reintroduce CC-1). [D-46]
- `capability_metadata (repo_id, cap_id)` is the deterministic per-cap metadata store; identity fields (name, category, detection_layer) first-writer-wins, mutable fields (confidence, locations_json, last_seen_sha) last-writer-wins. [D-42, D-43]

## Review state (CRS)

- `capability_review_state (repo_id INTEGER, cap_id TEXT, first_seen_at, last_seen_at, last_seen_sha, source, last_seen_source)`. No `status` column. [D-32]
- CRS is populated from `AllHeadCapabilities` (pre-subtraction, `json:"-"`), never from filtered `Capabilities`. [D-31]
- `source` (first-writer-wins) and `last_seen_source` (last-writer-wins) are separate columns. Values: `scan | init | backfill | lockfile_introduction`. [D-35, D-75]
- `reverted_present` = manifest `reverted` + reliable CRS `last_seen_at > DecidedAt`. Informational, never blocking. Inverse is `reverted_not_observed`; there is no "resolved." [D-33]
- `baselined_unreviewed` is a first-class state for `source='init'` caps: excluded from PR comments, included in CBOM with `authorized_by: null`. [D-34]
- `IsBaselineSource(source)` / `baselineSourcesSQL` is the single predicate for "pre-existing, newly analyzed" (currently `init` + `lockfile_introduction`). Firstrun-*event* sites (e.g., `CRSSeedingNeeded`) keep the literal `='init'` — provenance vs event. [D-75]
- Recording a decision without an authenticated identity is a hard `401`. `authorized_by` is a GitHub login (`ReviewerLogin`, not `ReviewerEmail`). [D-36]

## Baseline / firstrun

- `scan_kind TEXT CHECK IN ('pr', 'baseline')` on `scan_results`; partial unique index enforces at most one baseline per repo. Queries with PR-scoped semantics add `AND scan_kind = 'pr'`. [D-52]
- Baseline scan is written with `pr_merged = NULL`. [D-53]
- `SaveBaselineScan` is a dedicated method using `INSERT OR IGNORE`; `SaveScan` remains a plain `INSERT`. [D-54]
- Firstrun cap is 500 files, selected in path-lexicographic (Git tree) order; remainder disclosed as `GapNotScanned` with reason including selection criterion. [D-62, D-63]
- Firstrun coverage-gap disclosure: cap-exceeded and unsupported-language files emit `GapNotScanned`. `BuildCBOM` unions baseline + PR scan gaps; **baseline wins on same-path dedup**. [D-60]
- AST support: Go (`.go`), Python (`.py`), JavaScript (`.js .mjs .cjs`). `scannableExts` in `collectSourceFiles` must stay in sync with `extToLang` in `scanner.go`. Unsupported languages emit `GapNotScanned / "unsupported language: X"`. [D-61]
- Baseline lifecycle: `pending → in_progress → complete`. Pending row is written synchronously in the install handler before async dispatch. Complete flip is strictly after the final capability batch commits. [D-64]
- Every reader of baseline-derived state guards on status: anything but `complete` returns "baseline in progress," never a clean/empty result. [D-64]
- Async concurrency: atomic claim (`UPDATE ... WHERE status='pending'`, rows-affected check), progress-based staleness via `last_progress_at`, sweep restart uses the same conditional-UPDATE pattern, restart clears partial state, re-install resets to `pending`. [D-65]

## Dependency coverage

- Go: `// indirect` requires detected at `Confidence: 0.70` (closes AP-4). [D-72]
- Python / JS: transitive deps parsed from `poetry.lock` / `package-lock.json` when present. No lockfile → `GapTransitiveUnanalyzed` emitted (informational, deduped one-per-ecosystem, `Path` field carries the ecosystem token, not a real path). [D-72, D-73]
- Lockfile transitions: `present→present` = normal set-diff; `absent→present` = ALL transitive deps route `baselined_unreviewed` under source `lockfile_introduction`; `present→absent` = re-emit gap, mark caps `evidence_lapsed` (`evidence_lapsed_at` column), do not treat as removed. [D-74]
- New external-format parsers pre-validate before `ScanRemote`; parse failure emits `GapTransitiveUnanalyzed` (never empty set, never scan abort). [D-76]

## Reconciliation and ingestion (Layer 2 / T-9, T-11)

- **Authorization proof chain:** a cap is authorized iff a confirmed decision on a merged PR exists (i.e., it's in `GetKnownCapIDs`). Merge state alone, `StatusVerified`, `TotalCaps`, `novel_count` are NOT authorization signals. [D-56]
- `JoinFinding` uses nearest-first proximity; true ties (identical line delta) produce `unmatched`, not a match. [D-58]
- claude-security adapter treats absent `format_version` as v1; unfixable limitation flagged for review on major-version bumps. [D-59]

## UI (Tier 1 governance surface)

- Governance findings render as three visual kinds — SEVERITY (`unreviewed_merged`, `unanalyzed_reach`), CONTRADICTION (`reverted_present`), STATUS (`pending`, `in_progress`, `none` with zero scans) — sorted contradiction → severity → status. [D-78]
- Numeric capability counts are structurally suppressed for any repo whose baseline is not `complete`; the STATUS pill takes the column. Closes D-64 phantom-clean at the UI surface. [D-78]
- CSS discipline: `var(--amber)` / `var(--blue)` for foreground text; tinted hex only for card backgrounds. Icon + label distinguish kinds (survives monochrome / grayscale print). [D-78]
