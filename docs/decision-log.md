# TASS — Decision Log

**Status:** Living document · **Last updated:** 2026-09-04 (D-80–D-85 added: retroactive BP-1…BP-5 decisions + Locations init bug)
**Companion docs:** `architecture.md` (enforced spec) · `docs/repositioning-work-order.md` (task list)

---

## How to use this

`architecture.md` says *what the system is*. This says *why it is that, and what we already rejected*.

Anything decided here is settled until explicitly reopened. If a session proposes something in **§6 Rejected Options**, point it at the entry rather than re-arguing the case. If a decision here contradicts `architecture.md`, the spec wins on behaviour and this document is the defect — fix the log, note it in §7.

Decision IDs are stable and never reused. Superseded entries stay, marked, with a pointer forward.

---

## 1. Strategic position

### D-1 · Category change: scanner → capability control plane · 2026-07-23

TASS is not a security scanner. It is a deterministic control plane for what software is allowed to reach.

Three legs:

| Leg | Mechanism |
|---|---|
| **Declare** | `tass.contract.yaml` — policy-as-code for permitted reach |
| **Enforce** | Deterministic dep + AST diff; blocks only on contract violation |
| **Verify** | Layer 2 reconciles declared capability against observed runtime egress |

**Why:** the previous framing ("catches capabilities AI-generated code introduces, blocks the PR until reviewed") described the weakest 20% of what was actually built. `tass.contract.yaml`, the mitigation generator, and `internal/runtime/` all existed and none appeared in the pitch. This was a positioning-artifact problem, not a product problem.

### D-2 · Determinism is a correctness property, not a tradeoff · 2026-07-23

Any change producing different output on identical input is a defect, regardless of how much better the output is.

**Why:** this is the entire moat. Anthropic's Claude Security (shipped 2026-07-23) states in its own docs that two scans of the same code can surface different findings — inherent to multi-agent reasoning, and the correct tradeoff *for discovery*. It is disqualifying for control. You cannot enforce a policy that answers differently on identical input, and you cannot put a stochastic result in a regulatory submission.

Every engineering decision in §3 descends from this.

### D-3 · Discovery is out of scope · 2026-07-23

Vulnerability hunting, fuzz enforcement, and exploit reasoning belong to other tools. TASS governs reach.

**Why:** competing on discovery against a multi-agent Claude swarm is unwinnable and the lane is now thoroughly occupied. Conceding it early is clarifying rather than costly.

### D-4 · Buyer is the CISO / GRC function, not the developer · 2026-07-23

The developer experiences pure cost. Value accrues to whoever answers auditors. Product decisions resolve in favour of the audit artifact over developer convenience — **except** where developer friction threatens adoption, in which case adoption wins (see D-6).

Artifact name for procurement: **Capability Bill of Materials (CBOM)**. Sits next to SBOM, which already carries mandate pressure and budget lines. SBOM says what is in it; CBOM says what it can reach, who authorised that, and whether it actually does.

### D-5 · Position as complement to Claude Security, not competitor · 2026-07-23

One-liner: *Claude Security finds what's wrong with your code. TASS governs what your code is allowed to reach — and produces the same evidence, every run, tied to a commit.*

Supporting argument: Claude Security's patches are AI-authored changes to the codebase. Its reviewer agent vouches that a patch introduces no new vulnerability — but "no new vulnerability" is not "no new reach." An AI-authored fix that adds a dependency or egress path is a governance event nothing in that stack catches. **You do not audit the agent with another agent.**

Concrete integration: T-11 ingests `CLAUDE-SECURITY-RESULTS.jsonl`.

---

## 2. Product decisions

### D-6 · Only contract violations block merges · 2026-07-23 · `I-7`

Novel-but-permitted capabilities are recorded and surfaced. They do not gate.

Opt-in escape hatch for orgs that want strictness:

```yaml
enforcement:
  block_on:
    - contract_violation      # always active, not removable
    - novel_capability        # opt-in, default OFF
```

**Why:** every merge-blocking tool ends up either load-bearing or uninstalled; there is no middle. Blocking for confirmation of something the developer did an hour ago is the weakest possible justification, and it trains reflexive click-through, which destroys the value of the cards that matter. **Nobody resents a gate they authored.** This is also what makes the contract file load-bearing, which is where lock-in lives.

### D-7 · TASS never writes to a customer repository · 2026-07-23 · `I-8`

GitHub App permission is `contents: read`. The CBOM is generated from authoritative SQLite state and exported on demand.

**Why:** resolves two independent problems with one deletion. Removes the merge-conflict surface (concurrent PRs appending to one YAML with automated commits — the most-hated property of lockfiles). Removes the worst vendor-security-review question: a third-party service holding write access to source while selling supply-chain hygiene.

Export surface: `tass export-cbom --repo <full_name> [--at <sha>]` and `GET /api/v1/cbom?repo=&at=`.

### D-8 · Dynamic Red-Team check deleted; `GenerateFuzzStub` survives · 2026-07-23

The gate is gone. The generator is an on-demand artifact from the verify UI and `tass fuzz-stub <capability-id>`.

**Why the gate died:** it byte-scanned an adjacent `_test.go` for the substring `func Fuzz`. `func FuzzNothing(f *testing.F) {}` satisfied it — a hard merge block measuring whether six characters were typed. It was also Go-only (`_test.go`, `testing.F`) despite a scanner supporting Python and JavaScript, firing inconsistently across polyglot repos. It was a second blocking check on top of the first. And fuzzing is discovery (D-3).

**Why the generator lived:** same code, opposite relationship with the user. The gate was a tax; the artifact is a gift.

### D-9 · AI-signature detection deleted · 2026-07-23

**Why:** signals were a `Co-authored-by` trailer (opt-in, removable, trivially spoofed) and "many lines across new files with no history" (describes every scaffold, migration, vendored file, and generated client). It occupied the first section of the most-read output with the least defensible claim in the product. It also ages to zero — within roughly eighteen months "AI-generated" describes nearly all code. The capability-diff mechanism never depended on it.

### D-10 · "Trusted AI Security Scanner" retired · 2026-07-23

TASS stands alone as a wordmark. Category language: **capability governance**. Artifact: **CBOM**.

**Why:** "scanner" plants the product in the lane conceded under D-3. "AI" dates it.

**Not renamed** (user-visible contracts): binary name, module path, `tass.manifest.yaml`, `tass.contract.yaml`, capability ID prefixes.

### D-11 · LLM egress classification moves from rule to contract · 2026-07-23 · *pending T-8*

Hardcoded provider hostnames leave the `.scm` predicate. Query broadens to capture all string-literal URLs at outbound call sites; classification happens in Go against built-in defaults plus `llm_egress:` and `internal_llm_wrappers:` from `tass.contract.yaml`.

**Why:** enterprise feature code does not call `api.openai.com` — it calls an internal gateway through a wrapper module. The highest-value detection category currently fails precisely where the buyer lives.

**Why not template the `.scm`:** Tree-sitter predicates compile at query-load time. Generating queries from config makes rule loading nondeterministic (violates D-2) and much harder to test.

### D-12 · AP-5 resolved to an explicit field · 2026-07-23

`ManifestEntry` gains `endpoints: []string`, populated at detection time from the `@url` capture. The alternative — scanning `Locations`-adjacent evidence fields — is rejected (§6).

---

## 3. Engineering decisions

### D-13 · Ref validation by elimination, not stderr matching · 2026-07-23 · T-1

`validateRef` runs `git cat-file -e <ref>^{commit}` once per scan. Once the ref is known good, an `ExitError` from `git show <ref>:<path>` *is* a missing path, by elimination.

**Why:** the original plan matched on `"path X does not exist in Y"` and `"invalid object name"`. Those strings are gettext-translated when `LANG`/`LC_ALL` is non-English and have been reworded across git versions. On a French-locale machine every missing file becomes an operational error, and post-T-2 that aborts every scan. String-matching localised output is nondeterministic across environments (D-2).

Cost: one extra subprocess per scan rather than per file.

### D-14 · Only `*exec.ExitError` maps to `ErrObjectNotFound` · 2026-07-23 · T-1

Any other error type from `cmd.Run()` propagates unwrapped.

**Why:** the elimination argument (D-13) covers ref-related failures only. Fork/exec failure under resource pressure, corrupt pack files, context cancellation, and mid-scan permission changes all occur *after* `validateRef` passes. Mapping them to not-found silently produces an empty base capability set → false novel capabilities → **AP-1 reintroduced through a side door.**

### D-15 · `LC_ALL=C` on every `exec.Cmd` · 2026-07-23 · T-1

Belt-and-braces alongside D-13.

### D-16 · `ScanDiff` aborts on an invalid base ref · 2026-07-23 · T-1

Behaviour change, intended. Previously produced a completed scan with an empty base and wrong results — every pre-existing capability surfacing as novel.

**Note:** this is load-bearing for D-13. You cannot argue by elimination if validation was skipped.

### D-17 · `ErrObjectNotFound` logs at Debug at the call site · 2026-07-23 · T-1

Non-`ErrObjectNotFound` errors stay at Warn.

**Why:** for a base-ref lookup, not-found is the expected path for every file added in the PR — not an anomaly. Logging it at Warn generates noise that looks like errors on ordinary PRs.

### D-18 · `gitShowFile` is base-ref only; HEAD is the working tree · 2026-07-23 · T-1 (F-1)

Confirmed during T-1: `gitShowFile` is called only with `baseBranch`. HEAD content comes from `os.ReadFile`. HEAD is implicitly validated by `gitChangedFiles` — a bad HEAD fails `git diff` before `validateRef` is reached.

**⚠ Fragility recorded, not yet mitigated.** That validation is *implicit and ordering-dependent*. If `ScanDiff` is ever given a precomputed changed-file list — which T-1b/T-2 may well want, since the pipeline already has one from the PR Files API — `gitChangedFiles` stops running and the implicit HEAD validation silently disappears. A doc comment on `gitShowFile` flags this. **T-2 must re-check it if the call signature changes.**

### D-19 · A failure must never default to "absent" · 2026-07-23 · *general principle*

Any code path where an error is interpreted as "the thing isn't there" is suspect until proven otherwise.

**Why:** this exact shape has now appeared three times in two tasks:

1. `gitShowFile` returning `nil, nil` on operational errors → empty base → false novel capabilities (AP-3 / D-14)
2. A bad HEAD ref returning `ErrObjectNotFound` for everything → capabilities silently vanish (F-1)
3. An invalid base SHA 404ing every Contents API base fetch → every file reads as new in this PR (OQ-6)

Cases 1 and 3 produce **false positives** — visible, annoying, someone complains. Case 2 produces a **false negative** — an unauthorised capability ships and nothing anywhere says so. For a product claiming complete accounting of reach, the second class is the worse bug and the harder one to notice.

Rule: classify failures at the point of origin. Never let a caller infer absence from an unclassified error.

### D-20 · Coverage gaps are disclosed in output, not logged · 2026-07-23 · T-1b

When TASS cannot scan a file it was supposed to scan, the scan result carries a `coverage_gaps` entry (path, ref, reason), surfaced in the PR comment and the check run summary.

**Why:** a log line at Warn is not disclosure — nobody reading the PR comment sees it. A scan that reports "N capabilities" while silently having skipped three changed files produces a CBOM that is incomplete and does not say so. **TASS never reports coverage it does not have.**

Applies to: head-file fetch failures (T-1b), transitive dependency gaps (OQ-3), and anything else where the tool's reach is narrower than its claim.

Does not abort the scan — renames and races are legitimate and common. Disclosure, not failure.

---

### D-21 · `ErrObjectNotFound` lives in `pkg/errs` · 2026-07-23 · T-1b

New one-file package. Both `internal/scanner` and `internal/github` import it. Message is `"object not found at ref"` — deliberately not git-specific, since it now also serves Contents API 404s.

**Why:** §1.2 defines `pkg/*` as shared types with no internal imports, which is exactly what a sentinel needed by two independent fetch mechanisms is. Defining it in `internal/scanner` would imply the AST package owns not-found semantics for HTTP fetches. `internal/github → internal/scanner` is permitted by §1.2, so this is a semantic choice rather than a dependency-graph necessity.

---

### D-22 · Base subtraction belongs inside the scanner, before `manifest.Diff` · 2026-07-23 · T-2

`novel = caps(HEAD file) − caps(BASE file) − caps(manifest)`. The subtraction of base caps runs inside `ScanRemote` (Layer 1 loop), not in the pipeline before `manifest.Diff`. `manifest.Diff` sees only head caps minus base caps — the set that is genuinely new in this PR — and filters against the committed manifest.

**Why:** Reversing the order (subtract manifest first, then base) loses the ability to distinguish "pre-existing unmanifested cap that was already in the codebase before this PR" from "pre-existing unmanifested cap that appeared in this PR." The manifest alone is not a reliable filter for the base-branch state, because the manifest is committed on a separate cycle.

---

### D-23 · Rename handling: fetch base at `PreviousFilename`, key result by `Filename` · 2026-07-23 · T-2

`FetchBaseSourceFiles` checks `f.Status == "renamed"` and fetches base content at `f.PreviousFilename`. The result is stored in `baseSources` keyed by `f.Filename` (the new name). The scanner receives content keyed by the same path as the head file, so subtraction works without path translation.

**Why:** The GitHub Files API sets `filename` to the new name and `previous_filename` to the old name for renames. A base fetch at the new name always 404s at `baseSHA`. The key-by-new-name convention is required because the scanner's head files map uses new names; a mismatch in keys would silently skip base subtraction (AP-1 reproduced for every rename).

---

### D-24 · `CoverageGap.Kind`: `not_scanned` vs `not_compared` · 2026-07-23 · T-2

`GapNotScanned` — the HEAD file could not be fetched; the file was genuinely not examined; this is a real coverage loss that counts toward the operational failure threshold. `GapNotCompared` — the HEAD file was scanned; the base version was unavailable (fetch error, extension change, new file); all head caps are treated as novel (conservative); this does not count toward the threshold.

**Why:** A PR renaming 20 files with extension changes would trigger the >50% operational failure threshold under the original undifferentiated gap model, even though every head file was successfully scanned. The threshold must measure genuine coverage loss, not conservative over-inclusion.

---

### D-25 · Operational failure threshold counts `GapNotScanned` only · 2026-07-23 · T-2

The `>50% of attempted source-file fetches produced gaps` threshold (pipeline step 5) is computed over `GapNotScanned` gaps only. `GapNotCompared` gaps are disclosed in the PR comment but do not contribute to the threshold.

**Why:** D-24 establishes the distinction. The threshold is a proxy for "TASS could not do its job for a significant fraction of the PR." That condition is true only when head files are unreadable (`not_scanned`); it is not true when head files were scanned but base comparison was skipped (`not_compared`).

---

### D-26 · `rules_hash` is a 16-char sha256 of sorted rule file content · 2026-07-23 · T-2

`ASTScanner.RulesHash` is computed in `LoadRules` / `loadLangRules` by feeding `"lang:{name}\n"` + each `.scm` file bytes + each `.meta.yaml` file bytes into a `sha256.New()` writer in deterministic (alphabetical) order. The hash is truncated to 16 hex chars for readability in cache keys and debug logs.

**Why:** The base cap cache (migration 007) is keyed on `(repo_id, base_sha, path, rules_hash)`. Without the rules hash, a deploy with updated rules would silently reuse cap ID sets computed under the old rules — a correctness violation. The hash invalidates entries on rule change while keeping entries stable across code-only deploys (no content change in `.scm`/`.meta.yaml` files).

---

### D-27 · `contract_violation` must not appear in `enforcement.block_on` · 2026-07-23 · T-4

The schema enum for `block_on` items contains only `"novel_capability"`. `"contract_violation"` is intentionally absent.

**Why:** D-6 states contract violations are "always active, not removable." If `contract_violation` appeared in the list, it would imply the customer can opt out by omitting it. `block_on: []` would then disable policy enforcement — a bypass path opened through the policy file itself. AP-8 fetches the contract from the base branch specifically to prevent bypass-via-PR; this would reopen the same door from inside.

The implementation reads: `BlocksOnNovelCap()` scans `Enforcement.BlockOn` for `"novel_capability"` only. Contract violations are checked unconditionally before the `BlockOn` slice is consulted (see `determineConclusion` priority order). Even if a future schema version adds items to the enum, violations must remain unconditional.

---

### D-28 · T-4 ships with a review-pressure gap; T-4b closes it · 2026-07-23 · T-4

Removing the `action_required` gate removes the only forcing function that required a developer to open the TASS verify page before merging. After T-4, review pressure comes from the PR comment table and dashboard visibility — but neither is binding.

**The gap:** a novel capability can merge unreviewed indefinitely. It re-surfaces on every scan (attestation is preserved — nothing enters the CBOM without a decision), but there is no escalation signal when it has been sitting unreviewed for 40 days.

**Why shipped anyway:** the gate trained reflexive click-through (D-6). A visible-but-non-blocking review surface is better than a blocking surface that is bypassed reflexively. The CISO's enforcement mechanism is the contract file, not the check run.

**T-4b closes this** by making "unreviewed" a distinct, visible capability state with age: `/graph` filter, `/api/v1/graph` for SIEM polling, and PR comment distinguishing first-seen from re-surfacing. The timestamps already exist in SQLite; T-4b is surfacing work.

---

### D-29 · `RequiresFuzzing` not in a dedicated column; no migration needed · 2026-07-24 · T-5

`RequiresFuzzing bool` was stored inside the `capabilities_json TEXT` blob in `scan_results`, not as a dedicated column. Deleting the field from the `Capability` struct is a JSON schema change only — old rows with `"requires_fuzzing": true` are silently ignored by `json.Unmarshal` (the zero value of the deleted field is effectively false, which is the correct post-T-5 behavior). No SQL migration is needed.

---

### D-30 · Store observations, derive judgment · 2026-07-23 · *general principle*

Any table recording what the system saw stores **facts about observation** — timestamps, SHAs, sources. States, statuses, and classifications are **derived at read time** by joining those facts against current authoritative state.

**Why:** a stored derivation goes stale the moment its inputs change, and the divergence is silent. `capability_review_state` storing `status` would have gone wrong the first time a reverted capability was re-confirmed. Deriving it means the answer cannot be stale. Recurs as P-2 (CRS), U-10 (`pr_merged`), and the original D-19 shape.

### D-31 · CRS populates from the pre-subtraction head set · 2026-07-24 · T-4b

`CapabilitySet` gains `AllHeadCapabilities []Capability` with `json:"-"`. `ScanRemote` fills it before T-2's base subtraction. `PopulateCRS` consumes it; `manifest.Diff`, `SaveScan`, and the PR comment continue consuming `Capabilities`.

**Why:** two filters sit between detection and storage — `Diff()` removes anything in the manifest, and T-2's base subtraction removes anything present at base. Populating CRS from either filtered set means a reverted, confirmed, or simply unchanged capability never updates `last_seen_at`, so `reverted_present` can never fire. `json:"-"` is load-bearing: `AllHeadCapabilities` must never reach `scan_results.capabilities_json`.

### D-32 · `capability_review_state` schema · 2026-07-24 · T-4b

```
repo_id          INTEGER NOT NULL     -- matches every other table; NOT text
cap_id           TEXT    NOT NULL
first_seen_at    TEXT    NOT NULL
last_seen_at     TEXT    NOT NULL
last_seen_sha    TEXT
source           TEXT    NOT NULL DEFAULT 'scan'   -- first-writer-wins
last_seen_source TEXT    NOT NULL DEFAULT 'scan'   -- last-writer-wins
PRIMARY KEY (repo_id, cap_id)
```

No `status` column (D-30). `repo_id` is INTEGER because every existing table declares it so — SQLite does not equate `'5'` and `5`, and a type mismatch on a join returns **zero rows with no error**.

### D-33 · `reverted_present` vs `reverted_not_observed` · 2026-07-24 · T-4b · **closes OQ-9**

A capability at manifest status `reverted` whose CRS `last_seen_at` is **later** than its revert decision is `reverted_present` — a recorded human decision contradicted by observed reality. Informational in the PR comment (never blocking), in the CBOM, and in the SIEM aggregate. The manifest stays at `reverted`; the decision record is not rewritten by an observation. The inverse is **`reverted_not_observed`**, never "resolved" — absence of observation is not evidence of removal, and PR scans are diff-scoped so non-observation overwhelmingly means *not scanned*.

**This is the resolution of OQ-9.** It is neither option (a) re-surface-as-novel (loses the human decision) nor (b) a new `reverted_pending` status. It is a derived state over facts already stored.

### D-34 · `baselined_unreviewed` is a first-class state · 2026-07-24 · T-4b

Capabilities written to the manifest by `tass init` / firstrun as `auto_detected` are in the manifest, therefore never novel, therefore never in any PR comment, therefore never reviewed. Treated as its own state: excluded from PR comments, included in the CBOM with `authorized_by: null`, counted separately in the SIEM aggregate, aged from install. A repo that ran `tass init` on a mature codebase had its entire pre-existing surface silently baselined with no accountability thread — visible only once a review-state model existed to contrast against.

### D-35 · `source` and `last_seen_source` are separate columns · 2026-07-24 · T-4b

`source` records how `first_seen_at` was obtained (first-writer-wins). `last_seen_source` records how `last_seen_at` was obtained (last-writer-wins). Values: `scan`, `init`, `backfill`.

**Why:** the migration backfill derives `last_seen_at` from `capabilities_json`, the **diff set** — the last scan where the capability was *novel*, not where it was *present*, hence a lower bound. With one column, a row later refreshed by a real full-head scan would carry accurate data while still serving the "not reliable" caveat forever.

### D-36 · Attestation requires an authenticated identity · 2026-07-24 · T-4b

Recording a capability decision with no session is a hard `401`; the `decidedBy := "anonymous"` fallback is deleted. `authorized_by` is the field the product is sold on — an unsigned attestation is not an attestation. `CapabilityDecisionRow.ReviewerEmail` renamed `ReviewerLogin` (it holds a GitHub login; the mislabel would propagate into the CBOM).

### D-37 · Manifest state derives from SQLite, not the repo file · 2026-07-24 · T-15

`Diff()` stops fetching `tass.manifest.yaml` from the repo at `BaseSHA`. The known set is derived:

```sql
SELECT DISTINCT vd.capability_id FROM verification_decisions vd
JOIN scan_results sr ON sr.id = vd.scan_id
WHERE sr.repo_id = ? AND (sr.pr_merged IS NULL OR sr.pr_merged = 1)
UNION
SELECT cap_id FROM capability_review_state
WHERE repo_id = ? AND source = 'init'
```

Decisions supply `confirmed`/`reverted`; `source='init'` CRS rows supply `auto_detected`. **Why:** I-8 removes the manifest commit, so the repo file freezes; `Diff()` against frozen state makes every confirmed cap novel again. Reading `manifest_history` fails too (X-3). Enabled by T-4b: before CRS, `auto_detected` lived only in the YAML. Verified nothing reads `ManifestEntry.Status` for anything but novelty; policy generation filters on `Category` only.

### D-38 · Decisions count only when their PR merged · 2026-07-24 · T-15

The union filters on `scan_results.pr_merged`. **Why:** `verification_decisions` is scan-scoped and scans are PR-scoped. Today a decision reaches the base manifest only on merge — abandon the PR and the capability correctly stays novel. Under a SQLite union the decision row persists forever, so a capability confirmed on an abandoned PR would be permanently known, and the same capability added for real later would never surface: a false negative (D-19's worse class). Requires capturing merge state, which did not previously exist.

### D-39 · `pr_merged` is three-state · 2026-07-24 · T-15

`NULL` = pre-T-15, unknown. `0` = open. `1` = merged. The union applies `pr_merged IS NULL OR pr_merged = 1`. **Why not `DEFAULT 1`:** it collapses unknown into merged at write time, and any future INSERT that forgets the column silently gets "merged" — the unsafe direction. Treating unknown as merged is deliberate: the alternative invalidates every existing attestation on deploy. One false negative per abandoned-PR edge case beats guaranteed at-scale false positives at rollout (D-30 — policy in the query, not baked into the column).

### D-40 · After I-8, `manifest_history` snapshots are built from SQLite · 2026-07-25 · T-15 / I-8

`commitManifest` fetched the existing manifest **from the repo branch**, appended this cycle's confirmations, marshalled — accumulation only worked because the result was written back. Remove the write-back and each cycle records `frozen-base + this-cycle-only`, silently losing everything confirmed in between, and `PolicyHandler` builds NetworkPolicy/IAM from it. So the snapshot is marshalled from the SQLite union plus confirmed decisions. Different change from deleting a call.

### D-41 · Filters compose invisibly; the failure is silence · 2026-07-24 · *general principle*

Five times this arc, a correctly-written derivation produced nothing because an upstream filter removed its input: AP-1 (T-2), `reverted_present` v1 (CRS from `novelCaps`), v2 (CRS from base-subtracted `capSet.Capabilities`, R-1), backfill from the diff-set `capabilities_json` (S-2), and the union reading sparse `manifest_history` (U-2). Every one compiled, passed its own tests, returned empty/wrong with no error. **Rule:** when adding a consumer of an existing data flow, trace what has already been removed upstream before assuming the input is complete. Corollary: T-2's base subtraction is correct for novelty and wrong as a data source for anything else — correctness is relative to purpose.

**Second corollary (ZZ-1):** writing to a field is not the same as it being consumed. A correct write into a field nothing reads is indistinguishable from no fix, and passes every write-side test. When a fix populates a field another system reads, verify the read path end-to-end — the filter that drops `llm_execution` three functions downstream was invisible from the write side, and only a read-path reconciliation test surfaced it. Write-side tests are necessary, not sufficient.

### D-42 · `capability_metadata` table — deterministic metadata store · 2026-07-24 · T-16

```
repo_id INTEGER, cap_id TEXT, name TEXT, category TEXT, detection_layer TEXT,
confidence REAL, locations_json TEXT, last_seen_sha TEXT, metadata_source TEXT,
PRIMARY KEY (repo_id, cap_id)
```

Two consumers needed metadata at read time — I-8's reconstruction and `PolicyHandler` — and both were joining `capabilities_json`, which is the diff set (misses base-present caps) and multi-row per capability (nondeterministic "which row," so `PolicyHandler` could emit different IAM from identical state, violating D-2). One table keyed on `(repo_id, cap_id)` fixes both.

### D-43 · Write policy splits by fact type: identity vs current-state · 2026-07-24 · T-16

Identity fields (`name`, `category`, `detection_layer`) first-writer-wins; mutable fields (`confidence`, `locations_json`, `last_seen_sha`) last-writer-wins via `ON CONFLICT DO UPDATE`. **Why:** `Locations` moves when code moves; `confidence` shifts with detection quality and the indirect-dep rule (T-3 → 0.70). First-writer-wins pins them forever, so `PolicyHandler` cites a file:line the capability left months ago — deterministic but deterministically stale. Generalises D-35: ask of every field whether it describes *origin* or *now*; the two must not share a write policy.

### D-44 · Manifest reconstruction derives from SQLite, deterministically ordered · 2026-07-25 · I-8

`commitManifest` deleted. `buildManifestSnapshot` unions `GetKnownCapIDs` with the current cycle's decided caps, resolves metadata via `GetCapabilityMetadata` (with a `scan.Capabilities` fallback), applies precedence, sorts **entries and locations within each entry**, marshals, hands to `SaveManifestSnapshot`. No GitHub read, no repo write. The double sort matters: entries sorted but locations unsorted still produce byte-different snapshots from identical state, so `manifest_history` shows phantom diffs (Z-3). `result.ManifestCommitted` renamed **`ManifestSnapshotted`** (Z-1) — meaning changed from "committed to branch" to "saved to `manifest_history`"; the rename forces the compiler past every reader.

### D-45 · Snapshot status precedence, and the fourth branch · 2026-07-25 · I-8 / AA-1

Precedence: **current-cycle decision > merged historical decision > init baseline > detected-but-undecided** (→ `auto_detected`). The fourth branch was first written "unreachable," guarded by the `allDecided` invariant — **which T-4 removed**: post-T-4 a PR merges with novel-but-permitted caps undecided, so the branch is live and load-bearing. Snapshots must therefore build on merge, not only on full decision: the `pull_request.closed` handler calls `BuildMergeSnapshot` for any scan not already `StatusVerified`. `auto_detected` is the honest label — TASS detected it, no human ruled — same semantics as D-34.

### D-46 · Merge snapshot is synchronous, by necessity not preference · 2026-07-26 · CC-1 / DD-1

`BuildMergeSnapshot` runs **synchronously** in the `pull_request.closed` handler, immediately after `UpdateScanMerged`, same goroutine. **Why sync is required (CC-1):** correctness depends on merge state committing first. `UpdateScanMerged` sets `pr_merged = 1`; `GetKnownCapIDs` filters on `pr_merged = 1` to decide which decisions count. If the snapshot races ahead, a capability **reverted on the just-merged PR** isn't yet visible as merged, falls through to the fourth branch, and a human's revert is silently rewritten to `auto_detected`. Sequential-in-one-goroutine gives a happens-before with no transaction boundary. `context.Background()` switched to the handler `ctx`.

**Cost (DD-1):** all seven operations embedded-SQLite, zero network, every query index-covered except one in-memory window function; tens of milliseconds against a 10-second webhook timeout, on a once-per-PR terminal event. Real but negligible; the correctness benefit is not optional. **Do NOT re-async without a `scan_id`-keyed queue** — bare async reintroduces CC-1. The queue is the reserved escape hatch if this ever becomes heavy.

### D-47 · Widening a data source has the same hazard as narrowing one · 2026-07-25 · *general principle*

D-41 catalogued derivations *starved* by an upstream filter. The mirror image (Z-2/AA-1): the SQLite union *added* capabilities the old `commitManifest` structurally excluded (it only ever wrote confirmed caps), so a case that never existed — detected-but-undecided reaching the snapshot builder — suddenly did, with no branch to handle it. **Rule:** when a change makes an existing consumer see *more* cases than before, audit that consumer for cases it was silently never exposed to. Narrowing starves; widening surprises. Both fail silently.

### D-66 · A property that holds "because everything happens at once" must be explicitly reconstructed when work moves async · 2026-07-28 · *general principle*

The recurring shape across T-14b: **sync execution gives you invariants for free that async execution has to rebuild by hand.** "Baseline exists when read" (TT-1), "exactly one worker" (UU-2), "no read of partial state" (SS-2), "no restart of a live worker" (UU-1/VV-1) — all were automatic under a single synchronous call and all became explicit engineering the moment firstrun spread across time.

**Rule:** when moving any operation from sync to async, enumerate every invariant that held *because it was synchronous* and rebuild each one explicitly. The window has edges; guard both.

Companion to D-41 (filters compose invisibly), D-47 (widening surprises), and D-77 (unmeasured ≠ absent): each captures a class of silent failure that emerges when the operating context changes in a way that voids a previously-free guarantee.

### D-77 · Absence of data is "unmeasured," not "absent" — a set difference is only as meaningful as its base set's completeness · *general principle*

The unifying lesson under EEE-1, K-1's cache poison, and OQ-19's firstrun gap: when a base/reference set is empty *because the data source didn't exist yet* (no lockfile, no prior scan, a 404'd fetch), "everything is new / nothing was there" is a **false conclusion**. Empty-because-unmeasured must be distinguished from empty-because-absent, and the transition from unmeasured→measured is a *baselining* event, not an *introduction* event. Any diff, cache, or reconciliation that computes "new = current − prior" must first establish that "prior" was actually *measured*, not merely *empty*. Companion to D-41 (filters compose invisibly) and D-47 (widening surprises).

### D-48 · The CBOM export derives live from the SQLite union, never from `manifest_history` · 2026-07-27 · T-7

`BuildCBOM` (shared by the `GET /api/v1/cbom` handler and the `tass export-cbom` CLI) calls the same union `buildManifestSnapshot` uses — `GetKnownCapIDs`, `GetMergedDecisionsByRepo`, `GetCapabilityMetadata` — and adds CRS `first_seen_at`/`last_seen_at`, coverage gaps for the latest merged scan, and `authorized_by` from the decision record. It does **not** read `manifest_history`.

**Why (X-8):** `manifest_history` is written only on completed review cycles / merge snapshots, so it lags between merges and for any repo with open PRs. The CBOM is the auditor-facing artifact — the one place staleness is least acceptable. Reading the last snapshot as authoritative current state is the S-1/X-3 error; the export re-derives per request. This is D-37 applied to the export path.

### D-49 · The CBOM five-state model, with `unreviewed_merged` split from `auto_detected` · 2026-07-27 · T-7 / FF-1

The six-state PR model collapses to five in the repo-level CBOM: the two open-PR states (`novel_new`, `novel_resurface`) are in-flight and excluded. The remaining five:

| Status | Condition | `authorized_by` |
|---|---|---|
| `confirmed` | merged decision = confirm | login |
| `reverted_not_observed` | merged revert, CRS `last_seen_at ≤ DecidedAt` or no reliable CRS row | login |
| `reverted_present` | merged revert, CRS `last_seen_at > DecidedAt` (reliable) | login |
| `baselined_unreviewed` | in known set via `source='init'`, no merged decision | null |
| `unreviewed_merged` | in a merged scan's capability set, no decision, not in base known set | null |

**Why `unreviewed_merged` is its own state (FF-1):** the initial plan folded merged-but-undecided caps into `auto_detected` alongside `tass init` baselines. Those are materially different governance signals — `baselined_unreviewed` is pre-existing debt TASS surfaced at install; `unreviewed_merged` is **a capability a human introduced in a PR that merged to production with no review**. Collapsing them hides the single sharpest row the CBOM can render. Same `authorized_by: null`, distinct status, counted separately.

### D-50 · One capability resolves to exactly one CBOM state; `baselined_unreviewed` wins overlap · 2026-07-27 · T-7 / GG-1

A capability can be both init-baselined and later present in a merged undecided PR. Precedence: the status branch checks decisions first, then membership in the known set (which includes `source='init'`), before the `unreviewed_merged` else. A cap in the known set via an init row therefore resolves to `baselined_unreviewed` and never reaches the `unreviewed_merged` branch. `GetUnreviewedMergedCapIDs` independently excludes `source='init'` caps (its third `NOT IN` clause), so the query and the branch logic agree. `fullSet` is a map, so multiple sources yield one entry regardless. No path to "neither"; overlap resolves deterministically to `baselined_unreviewed`. Tested (`TestBuildCBOM_BaselinedThenUnreviewedMerged`: count=1, status=baselined_unreviewed, unreviewed_merged=0).

### D-51 · Ambiguous (backfilled) reverts degrade toward *uncertainty*, not toward *clean* · 2026-07-27 · T-7 / HH-1

The `reverted_present` guard excludes `LastSeenSource == "backfill"` rows, because a backfilled `last_seen_at` is a lower bound (D-35) and could falsely fail `last_seen_at > DecidedAt`. But routing backfill rows to plain `reverted_not_observed` is **false reassurance**, not safe degradation: `reverted_not_observed` reads to an auditor as "plausibly removed," and a backfill row means "recent state genuinely unknown."

The else branch is therefore three-way, with two distinct notes:

1. reliable CRS, `last_seen_at > DecidedAt` → `reverted_present`
2. `LastSeenSource == "backfill"` → `reverted_not_observed` + **backfill note**: *"revert recorded; current presence unknown (pre-observation baseline — no diff-scoped scan has covered this file since)"*
3. no CRS row, or reliable `last_seen_at ≤ DecidedAt` → `reverted_not_observed` + **standard note**: *"not observed in scans since the revert decision; PR scans are diff-scoped and do not confirm removal"*

**Why:** an auditor must be able to distinguish "actively scanned, not detected, likely gone" (case 3) from "no recent observation exists at all" (case 2). Same P-4/D-30 family — the state name must not assert an observation the data doesn't support. The safe direction for ambiguity is *stated uncertainty*, not the reassuring state. Tested for the exact backfill note string, so an accidental collapse to the generic note fails.

---

### D-52 · `scan_kind` column discriminates baseline scans from PR scans · 2026-07-27 · OQ-19 / II-2

`scan_results` gains a `scan_kind TEXT NOT NULL DEFAULT 'pr' CHECK(scan_kind IN ('pr', 'baseline'))` column (migration 012). A partial unique index enforces at most one baseline per repo:

```sql
CREATE UNIQUE INDEX IF NOT EXISTS idx_one_baseline_per_repo
ON scan_results(repo_id) WHERE scan_kind = 'baseline';
```

`DEFAULT 'pr'` means every existing `SaveScan` INSERT is untouched.

**Query changes required:** `GetCoverageGapsByLatestMergedScan` + `GetRecentScans` get mandatory `AND scan_kind = 'pr'`. `GetUnreviewedMergedCapIDs` gets it as belt-and-suspenders. All other queries handle the baseline correctly without change (see D-53 for the `pr_merged = NULL` interaction).

**Why (II-2):** `pr_merged` already encodes three PR lifecycle states. The baseline is a fourth thing — not a PR at all. Encoding it as `pr_merged = 0` works only by coincidence of which queries currently filter on `pr_merged`. A future query written against `pr_merged` wouldn't know the baseline hides in the `0` bucket — the D-41/D-47 failure mode exactly. `scan_kind` is self-documenting at every query site.

### D-53 · `pr_merged = NULL` on the baseline scan · 2026-07-27 · OQ-19 / JJ-1

The baseline scan is written with `pr_merged = NULL`, not `0` or `1`.

**Why not `1`:** Asserts "this PR merged." The baseline is not a PR. A future author filtering `pr_merged = 1` would silently scoop up baseline rows.

**Why not `0`:** Means "open PR pending merge." Worked by accident (excluded the baseline from merged-scan filters) but the correct guard is `scan_kind = 'pr'`, not `pr_merged`.

**Why `NULL`:** Carries no signal — "this field does not apply." Passes the `IS NULL OR = 1` filter in queries that look at merged decisions, but since the baseline has no decisions, those queries return nothing for it regardless.

### D-54 · `SaveBaselineScan` is a dedicated storage method; `SaveScan` is unchanged · 2026-07-27 · OQ-19 / KK-1

`SaveScan` keeps its plain `INSERT`. `SaveBaselineScan` is a separate method using `INSERT OR IGNORE`.

**Why separate (KK-1):** Making `SaveScan` `INSERT OR IGNORE` globally would preserve broken first rows on PR-path retry. On a redelivered webhook, the first `scan_results` row may be written but `scan_capability_ids` may not; `OR IGNORE` would discard the complete second write in favor of the incomplete first. For the baseline, first-write-wins is correct (enforced by the partial unique index); for PR scans it is the wrong direction. The behavior difference belongs in two named methods, not a boolean parameter.

Baseline scan shape: `scan_kind='baseline'`, `pr_merged=NULL`, `pr_number=0`, `status=StatusVerified`, `novel_count=0`, `capabilities_json='[]'`.

### D-55 · Re-init split-brain is a known limitation deferred to T-14 · 2026-07-27 · OQ-19 / KK-2

On manifest-deleted re-init where code has changed: `SaveBaselineScan` no-ops (partial unique index) → `scan_capability_ids` frozen at original baseline. `PopulateCRS("init")` and `UpsertCapabilityMetadata("init")` run with **current** cap set → CRS/metadata reflect current code. Split-brain: scan_capability_ids reflects original install; CRS/metadata reflect current code.

**Why safe to defer:** degradation is toward staleness, not toward false novelty. Requires: (1) manifest deleted, (2) app reinstalled, (3) codebase changed between installs. Rare. Correct fix is explicit `--refresh-baseline` semantics (T-14 scope): delete existing baseline scan + scan_capability_ids, re-scan, re-write all three atomically.

---

### D-56 · Authorization proof chain for Layer 2 reconciliation (T-9) · 2026-07-27 · OQ-20

**Read this before scoping T-9.** T-4 removed the invariant "a PR cannot merge with undecided capabilities." Three later tasks each rediscovered that removal independently (I-8's fourth branch, the merge-snapshot trigger, the precedence chain). This entry maps every site that touches that invariant so T-9 does not become the fourth rediscovery.

#### What "authorized" means post-T-4

A capability is **authorized** if and only if it has a `confirm` decision from a merged PR — i.e., it is in the set returned by `GetKnownCapIDs`. Merge state alone (`pr_merged = 1`) is not authorization. `StatusVerified` on a scan is not authorization. `TotalCaps` / `novel_count` are not authorization denominators.

The authoritative sources for T-9:

| Question | Correct source | Do NOT use |
|---|---|---|
| Is this cap authorized? | `GetKnownCapIDs` → confirmed decision present | `pr_merged = 1` alone |
| Has this cap shipped unreviewed? | `GetUnreviewedMergedCapIDs` | `StatusVerified` on the scan |
| What fraction of merged caps are authorized? | `len(knownIDs)` / `(len(knownIDs) + len(unreviewedIDs))` | `GetStats.TotalCaps` |

#### Site map (OQ-20 audit, 2026-07-27)

| Site | Classification | Notes |
|---|---|---|
| `verifier.go:87` error string | **STALE** (fixed) | Pre-T-4 "fully verified" language replaced with "all novel capabilities decided" |
| `verifier.go:136–268` `allDecided` gate | **HOLDS** | Correctly gates `Decide()` completion; `StatusVerified` set only here |
| `verifier.go:450` `StatusVerified` early-return in `BuildMergeSnapshot` | **HOLDS** | Correct: `Decide()` already wrote the snapshot |
| `verify.templ:112` triple-condition success banner | **HOLDS** | Redundant guards; not a gate on authorization |
| `dashboard.templ:253` "Verified" pill | **STALE** (display only) | Label reads "safe" to a user; means "all novel caps acted on." T-9 must not treat it as authorization proof |
| `GetStats.TotalCaps` = `SUM(novel_count)` | **STALE** (doc-commented) | Includes unreviewed_merged caps; double-counts caps in multiple scans; wrong denominator for any authorization coverage calculation |
| `GetReviewCoverage` ratio | **STALE** (display only) | Denominator is `SUM(novel_count)` across all scans; deflates post-T-4 when merged PRs carry undecided caps. No gate built on it; T-9 must not use as authorization gate |
| `GetKnownCapIDs` | **HOLDS** | Only decided caps from merged PRs — the correct authorization signal |
| `GetUnreviewedMergedCapIDs` | **HOLDS** | Correctly identifies unreviewed-merged population; T-9 must treat these as not authorized |
| `determineConclusion` | **HOLDS** | T-4 removal correctly implemented; novel-but-permitted caps return `ConclusionSuccess` |
| `GetRubberStampRisk` | **HOLDS** | Behavioral metric on decision quality; not an authorization gate |
| `GetStats` per-developer decision counts | **HOLDS** | Scoped to merged PRs; counts decisions, not caps |

#### The invariant T-9 must not break

A merged scan with `Status = StatusPending` has `unreviewed_merged` caps. Those caps reached production without authorization. T-9's reconciliation engine must flag runtime egress from those caps as "production egress without authorization" — not as "permitted because the PR merged successfully." The check run conclusion (`ConclusionSuccess`) for a novel-but-permitted scan does not imply the caps are authorized; it implies the contract did not block the merge.

---

### D-57 · Signal-suppression expiry and the empty-field checklist · 2026-07-27 · T-9 (NN-1/NN-2 + LL-4)

**Standing principle:** Any stored operator judgment that **suppresses a signal** must bind to the observed state at decision time and re-surface when that state materially changes. Nothing is permanently silenced.

This is the T-9 formulation of the same invariant that produced D-33 (disposition staleness), D-36 (append-only, identity-authenticated), and D-46 (sync-by-necessity). Each of those fixed a different channel; this one is the first explicit suppression mechanism.

#### Suppression expiry rules (NN-1 / NN-2)

Applies to `unanalyzed_dispositions` rows with `disposition IN ('benign', 'ticketed', 'false_positive')`:

| Axis | Trigger | Applies to |
|---|---|---|
| Volume spike | `currentHitCount ≥ 10 × disposed_hit_count` | benign, ticketed, false_positive |
| Code change | `known_set_sha` changed | benign, ticketed only (NOT false_positive — NN-2) |

`false_positive` skips the code-change axis because a false-positive judgment is about measurement error, not about authorization state. The volume axis still applies because a 10× spike suggests the "noise floor" assumption was wrong.

`DispositionExpired(d, currentKnownSetSHA, currentHitCount)` in `internal/runtime/reconcile.go` is the canonical implementation. Test: `TestDispositionExpired_*` in `internal/runtime/reconcile_test.go`.

#### Empty-field checklist (companion to LL-4 / D-57)

Any new per-capability or per-endpoint field that starts unpopulated for all pre-existing rows must have its "empty means what?" question answered before shipping the first consumer:

| Option | When to choose |
|---|---|
| Backfill | The data is derivable from existing rows; do it in the migration (migration 010 did this for `locations_json`) |
| Fallback / degraded state | The computation is expensive or lossy; define a fallback behavior and document it (LL-3: `declared_not_observed` deferred with gate comment) |
| "Empty = pre-T-N cap, scraper applies" | Two-pass consumers must check empty before selecting scraper fallback (LL-4: `endpoints_json` on `capability_metadata`; `Endpoints []string` on `ManifestEntry`) |

The trap: silently treating empty as "none" in a consumer that expects populated data produces systematic under-reporting without any error signal — exactly the AP-5 gap this principle closes.

---

### D-58 · T-11 join tie-break: nearest-first proximity, true tie abstains · 2026-07-27 · T-11 (OO-2 / D-19)

`JoinFinding` in `internal/ingest/join.go` uses **nearest-first** proximity: when multiple capabilities fall within the tolerance window, the one with the smallest `|line_delta|` wins. A **true tie** (two capabilities at identical delta from the finding) produces `unmatched`, not a match.

**Why nearest-first, not first-found:** Scan-order in `capability_metadata` depends on write order, not semantic proximity. First-found would produce arbitrary, non-reproducible attribution across runs. Nearest is deterministic and human-meaningful (the call site closest to the sink is the most likely owner).

**Why true-tie → abstain:** Mis-attributing a vulnerability to the wrong capability is worse than not matching it (OO-2). An unmatched finding is still stored and visible; a wrongly-matched finding silently poisons the governance link between a cap and a security gap it didn't produce. The tie case is narrow in practice (two caps on the same file at the same distance from a sink), and abstaining surfaces the attribution ambiguity to the operator.

Tested by: `TestJoin_ProximityTieBreak_NearestWins`, `TestJoin_ProximityTrueTie_Abstains` in `internal/ingest/ingest_test.go`.

---

### D-59 · Known gap: absent `format_version` indistinguishable from a future version that dropped the field · 2026-07-27 · T-11 (PP-1)

The claude-security adapter in `internal/ingest/claudesecurity/adapter.go` treats an absent `format_version` field as v1 (backward compatibility with scans produced before the field was introduced). This is correct for all currently-known scanner output.

**Unfixable limitation:** If a future claude-security major version (v2+) restructures the output and omits the `format_version` field, the v1 adapter would parse it silently — potentially matching nothing or matching garbage, with no error signal. This reads as a clean scan, which is the PP-1 failure mode.

**Mitigation:** Any claude-security schema change visible in release notes should trigger an adapter review before running `tass ingest`. The presence of unexpected field shapes (`file` null where a string was expected, `line` absent) would surface as parse errors per-line rather than silent empty results, providing some early-warning signal. The limitation cannot be fully resolved without a mandatory version field in the output format.

**How to apply:** When claude-security publishes a new major version (check github.com/anthropics/claude-plugins-official changelog), verify the adapter before ingesting. If `format_version` becomes mandatory in a future release, drop the absent-version backward-compat path and require explicit versioning.

---

### D-60 · T-14a: firstrun coverage-gap disclosure · 2026-07-27 · T-14a

`collectSourceFiles` in `internal/github/firstrun.go` now returns `(map[string][]byte, []contracts.CoverageGap)`. Three gap classes are emitted and saved via `store.SaveCoverageGaps(ctx, baselineScanID, sourceGaps)` after `SaveBaselineScan`:

1. **Cap-exceeded files** — source-scannable files skipped after the 60-file cap is hit → `GapNotScanned, "source file not fetched (firstrun 60-file cap)"`.
2. **Unsupported-language files** — source-like extensions TASS cannot parse (`.ts`) → `GapNotScanned, "unsupported language: TypeScript"` (see D-61).

`BuildCBOM` unions two gap sources: `GetCoverageGapsByLatestMergedScan` (PR scan gaps, `scan_kind='pr'`, unchanged) and `GetBaselineCoverageGaps` (new storage method, `scan_kind='baseline'`). **Dedup rule: baseline wins.** When the same file path appears in both lists, the baseline gap (`GapNotScanned`, permanent — the file never entered the capability graph) is kept and the PR gap (`GapNotCompared`, transient — the file wasn't in this one PR's diff) is dropped.

**Rejected alternative — COALESCE (PR-else-baseline):** a natural first instinct is to prefer the PR gap when one exists and fall back to the baseline gap. This is wrong: once the *first* PR merges, `GetCoverageGapsByLatestMergedScan` returns that PR's 0–5 transient gaps, which replace the baseline's persistent firstrun blind spot (potentially hundreds of files). The permanent structural limitation vanishes from the CBOM the moment the first PR merges — the exact D-20 failure the product exists to prevent, triggered automatically by normal usage. The two sources answer different questions ("what did this PR miss" vs "what does this installation miss") and both must survive independently. Dedup by path with baseline-wins ensures `NotScannedCount` (D-25) never double-counts a same-path file.

**Why this matters (D-20):** before T-14a, a firstrun on a 500-file repo wrote zero coverage gaps and reported complete coverage. After T-14a the CBOM shows the actual scan boundary.

Tested by: `TestBaselineScan_FirstrunOnly_ShowsBaselineGaps`, `TestBaselineScan_BothExist_UnionShown`, `TestBaselineScan_SamePathBothGaps_BaselineWins` (different gap kinds on same path — if PR won, both Kind and NotScannedCount assertions fail with opposite values).

---

### D-61 · TASS language support boundary: unsupported-language files surface as coverage gaps, not silent omissions · 2026-07-27 · T-14a / RR-1

TASS parses three languages via Tree-sitter: **Go** (`.go`), **Python** (`.py`), and **JavaScript** (`.js`, `.mjs`, `.cjs`). `extToLang` in `internal/scanner/scanner.go` is the authoritative list.

TypeScript (`.ts`) was previously in `collectSourceFiles`'s fetch list but absent from `extToLang`. Files with `.ts` extension were fetched (consuming cap slots), passed to the scanner (which silently produced no output), and vanished from all outputs — no capability, no gap, no disclosure. A TypeScript-heavy repo showed clean CBOM coverage while TASS was blind to its entire call graph.

**Fix (RR-1):** `collectSourceFiles` now separates `scannableExts` (mirrors `extToLang` exactly: `.go .py .js .mjs .cjs`) from `unsupportedLangExts` (`{".ts": "TypeScript"}`). Files in `unsupportedLangExts` are not fetched (no wasted API quota against the 60-file cap) and emit `GapNotScanned / "unsupported language: TypeScript"` into the baseline coverage gaps. `.mjs` and `.cjs` were in `extToLang` but missing from the old `sourceExts`; both are now included in `scannableExts`.

**Standing maintenance rule:** `scannableExts` in `collectSourceFiles` must stay in sync with `extToLang` in `scanner.go`. A comment in `collectSourceFiles` names this dependency explicitly. When a new language is added to the scanner, remove it from `unsupportedLangExts` and add it to `scannableExts`.

**Disclosed product limitation for GRC:** TASS's AST capability detection covers Go, Python, and JavaScript as of 2026-07-27. TypeScript, Ruby, Java, Rust, and other languages appear in the CBOM coverage section as `GapNotScanned / "unsupported language: …"`, not as "scanned and clean." The CBOM capability list does not cover these languages' call sites. TypeScript is the highest-priority addition given its prevalence in web services.

### D-62 · T-14b scope: cap raised 60→500, true-full coverage deferred to T-14c · 2026-07-28 · T-14b (WW-1)

The baseline coverage problem has two distinct steps: (1) honest disclosure of the scan boundary (D-60, T-14a) and (2) eliminating that boundary. T-14b advances step 1 by raising the firstrun ceiling from 60 to 500 files while keeping the D-60 disclosure machinery (remaining files emitted as `GapNotScanned`). Step 2 — true elimination via checkpoint-resume across the GitHub API rate-limit budget — is a distinct engineering scope deferred to T-14c.

**What T-14b is:** Async baseline goroutine with atomic claim gate, progress heartbeat, sweep-based stale recovery, and `FinalizeBaseline` transaction. Six reader guards protect all CBOM/reconcile/compliance/stats paths from phantom-clean results during the baseline window. Migration 015 (`last_progress_at`). Concurrency and during-window tests.

**What T-14b is not:** Full coverage. A 2000-file repo gets 500 files scanned and 1500 disclosed as `GapNotScanned`. The CBOM, compliance reports, and any audit artifact must not claim completeness for firstrun. The correct claim: *"covers up to 500 source files in path-lexicographic order; remainder disclosed as `coverage_gaps`."*

**How to apply:** Any description of T-14b in code comments, UI text, or documentation must use "bounded + disclosed" language, not "full" or "complete." See D-63 for the selection-order invariant. T-14c is the entry for true full coverage.

### D-63 · Which 500: first 500 scannable files in GitHub API path-lexicographic order · 2026-07-28 · T-14b (WW-2)

`collectSourceFilesPaginated` fetches the repo tree via `GET /repos/:owner/:repo/git/trees/:sha?recursive=1`. GitHub returns tree entries in Git tree object order, which is **path-lexicographic** (Git stores entries sorted within each directory subtree). The 500-file ceiling applies to the first 500 scannable files in this traversal. Given the same commit SHA, the selection is **fully deterministic** — same order every run.

**Practical impact:** A path like `api/` sorts before `internal/`, which sorts before `vendor/` — typically prioritizing application code. However, a core service named `zservice/` sorts after test fixtures named `a_test/`. The selection is transparent (auditors can read the `coverage_gaps` entries to see which files were in the remainder), but it is not prioritized by importance, size, or recency.

**Disclosure in gap reason string:** Files beyond the ceiling carry the reason `"source file not fetched (baseline cap 500; selection: first by path order)"`, making the selection criterion explicit in the CBOM output.

**How to apply:** Do not describe the selection as random or arbitrary — it is deterministic and documented. T-14c may introduce true prioritization (by last-commit-date recency, file size, or depth) or eliminate the ceiling entirely with checkpoint-resume. Until then, auditors relying on the baseline for high-sensitivity paths should cross-reference which paths appear in `coverage_gaps`.

### D-64 · Async firstrun baseline: the pending-status lifecycle · 2026-07-28 · T-14b

Firstrun runs **async** (nothing depends on synchronous baseline completion). This creates a window between install and baseline-complete that did not exist under sync. The baseline carries an explicit status: **`pending` → `in_progress` → `complete`**, unified as one column, one lifecycle.

Critical mechanics:
- The **`pending` row is written synchronously in the install handler**, before the async dispatch (TT-1) — otherwise a sub-window exists where the repo is present with *no* baseline row, and reader guards keying on "status != complete" fall through to phantom-clean because there's no row to have a status.
- **Every reader** of baseline-derived state guards on status (SS-2): `GetKnownCapIDs`, `BuildCBOM`, `/api/v1/unreviewed`, stats/dashboard, `ReconcileWithStore`, coverage. Anything-but-`complete` returns "baseline in progress," never a clean/empty result.
- The **`complete` flip is strictly after the final capability batch commits** (TT-3) — before would let readers see `complete` on a baseline missing its last batch.

**Why:** sync firstrun made "baseline always exists when read" true for free. Async doesn't — the property has to be *made* true by the status guard at both window edges (the opening edge = no-row-yet, TT-1; the middle = partial reads, SS-2). The reconcile guard is load-bearing: a reconcile against a partial known set floods false `unanalyzed_reach` (highest severity), a credibility failure on every new repo.

### D-65 · Async baseline concurrency: atomic claim + progress-based stale sweep · 2026-07-28 · T-14b

Async + a restart mechanism means the baseline work can be triggered more than once (webhook redelivery, stale-sweep, manual). "Exactly one worker" is no longer automatic and is enforced:

- **Atomic claim:** `UPDATE ... SET status='in_progress' WHERE status='pending'`, check rows-affected — exactly one goroutine wins the `pending → in_progress` transition; losers exit (UU-2).
- **Progress-based staleness:** a `last_progress_at` column (migration 015) bumped each batch. The stale-sweep restarts only `in_progress` baselines with no progress in N minutes — **not** start-age — so a slow-but-live baseline on a huge rate-limited repo isn't killed and duplicated (UU-1).
- **The sweep uses the same atomic pattern:** its restart is a conditional `UPDATE ... WHERE status='in_progress' AND last_progress_at < now-N` checking rows-affected, not read-then-act — closing the sweep's own read-then-write race (VV-1).
- **Restart clears partial state** before re-scanning (VV-2 / KK-2).
- **Re-install resets to `pending`** rather than keeping a stale `complete` baseline (VV-3).

**Why:** the uniqueness constraint protects the *row*, not the *work*. Once work is retriggerable, the atomic claim is what makes "exactly one baseline runs" true, and progress-based staleness is what stops the healer (sweep) from becoming the disease (duplicate workers).

**Bug caught in build:** `SweepStaleBaselines` used `time.RFC3339` (T-separator) while SQLite `datetime('now')` uses a space separator; `' ' (0x20) < 'T' (0x54)` made every live baseline compare as permanently stale — the sweep would have restarted every running baseline immediately. Caught by `TestSweepStaleBaselines_DoesNotRestartLive` (the UU-1 test). Fixed to `"2006-01-02 15:04:05"`.

### D-67 · LLM egress: two detection paths, two contract fields · 2026-07-28 · T-8

T-8 implements LLM capability detection via two complementary paths, both driven by `tass.contract.yaml`:

**Path 1 — URL-gateway (string-literal HTTP calls):** `llm_http_client.scm` captures all `http.Get/Post/etc.` calls where the first argument is a string literal (the `.` anchor restricts to the first arg, avoiding multi-arg calls like `http.Post("url", contentType, body)` capturing the content-type). The captured URL is stored in `Capability.Endpoints`. `ClassifyLLMCaps` retains the cap only if at least one endpoint matches `IsLLMEndpoint` — which checks built-in defaults (12 providers) plus `llm_egress` and `internal_llm_wrappers` patterns from the contract as hostname globs. Non-LLM caps are dropped; `http_client` covers them as `network_access`.

**Path 2 — wrapper SDK (Layer 0 dep import):** `ClassifyWrapperDeps` reclassifies Layer 0 dep caps whose name or ID matches any `internal_llm_wrappers` pattern as `llm_execution`. This surfaces internal LLM wrapper module imports in the CBOM even when the HTTP call is inside the wrapper's implementation and no URL literal appears at the call site. Wrapper caps have no `Endpoints` — T-9 classifies them as `unanalyzed_reach`, which is the correct signal: "LLM wrapper present; gateway URL requires runtime observation."

**Contract field semantics:**
- `llm_egress`: hostname glob patterns for LLM gateway URLs — applied in `IsLLMEndpoint` for Path 1
- `internal_llm_wrappers`: package/module name patterns — applied in Path 1 (also checked in `IsLLMEndpoint` for the case where a gateway URL matches the wrapper's domain) AND in Path 2 (`ClassifyWrapperDeps`) for dep import detection

Both passes apply to `Capabilities` and `AllHeadCapabilities` so CRS is not polluted with non-LLM caps.

**Why two passes in sequence:** a single rule cannot cover both cases without violating D-11's "Why not template the `.scm`" prohibition. URL-literal detection is a static-analysis predicate; dep detection is a name-match against the dependency graph. These are fundamentally different signals; conflating them in one pass would require either dynamic rule generation (prohibited) or a contract-aware scanner (threading the contract through the scanner breaks the scanner's contract-agnostic design).

### D-68 · LLM classification reclassifies on next scan; historical caps are unchanged · 2026-07-28 · T-8 (XX-3)

Adding `llm_egress` or `internal_llm_wrappers` patterns to `tass.contract.yaml` affects only the next PR scan that touches the relevant files. Historical capabilities in `capability_metadata` remain classified as they were when originally detected. Same semantics as a rule hash change (D-26/J-1): the RulesHash in the base cap cache would invalidate, causing re-detection on next push to the same base SHA. No migration is needed; the behavior is the same as any rule update. **Auditors relying on historical classification correctness must re-scan after adding wrapper patterns.** This is a known limitation, not a silent regression — the CBOM reflects the classification at scan time.

### D-69 · firstrun LLM baseline uses built-in defaults; internal gateways are undisclosed · 2026-07-28 · T-8 (XX-4)

firstrun scans with a nil contract (no `tass.contract.yaml` exists yet for a fresh installation). `ClassifyLLMCaps` falls back to the 12 built-in provider hosts. `ClassifyWrapperDeps` is a no-op (nil contract). A repo routing all LLM traffic through an internal gateway will show zero `llm_execution` caps in its baseline CBOM. This is currently **undisclosed** — no coverage gap or CBOM metadata field explains the absence. The gap is real: a CISO reading the baseline CBOM for an internal-gateway LLM shop sees no LLM capabilities, which is incorrect. OQ-24 tracks the disclosure mechanism; fixing it cleanly requires a new coverage-gap kind or a CBOM metadata field neither of which exists today. Until OQ-24 is resolved, the workaround is to add `llm_egress` / `internal_llm_wrappers` to the contract and trigger a re-scan of the repo's source files.

### D-70 · LLM wrapper + T-9 reconciliation: two-tier resolution by gateway declaration · 2026-07-28 · T-8 (ZZ-1)

**Problem root cause (ZZ-1, wider than initially framed):** `ExtractNetworkEndpoints` filtered to `CatNetworkAccess` and `CatExternalAPI` only. `llm_execution` caps were excluded entirely. This meant the YY-1 gateway-declared path — which correctly populated `Capability.Endpoints[]` — was also broken: T-9 never read those endpoints because the cap was dropped before Pass 1 ran. Both the gateway-declared case and the no-gateway case produced `unanalyzed_reach`. YY-1 was fully broken, not half-fixed.

**Fix — two-tier resolution:**

*Tier 1 (gateway declared):* `ExtractNetworkEndpoints` now includes `CatLLMExecution` caps in Pass 1 (explicit `Endpoints[]` only; Pass 2 scraper is explicitly skipped for LLM caps because dep cap names are module paths, not hostnames). When the operator declares `gateway: llm-gateway.internal.corp` in their `internal_llm_wrappers` entry, `ClassifyWrapperDeps` populates `Endpoints: ["llm-gateway.internal.corp"]` on the reclassified dep cap, and T-9 reconciles the runtime egress to that gateway as a normal explicit match — `authorized_reach`, `unreviewed_reach`, or `unauthorized_reach` depending on the decision state of that cap. No novel finding type needed; the system works as designed.

*Tier 2 (no gateway declared):* When a wrapper is detected in the codebase but the operator did not declare its gateway host, the dep cap has `Endpoints: []`. `ExtractNetworkEndpoints` produces nothing for it. Runtime egress to the actual gateway finds no match. Rather than `unanalyzed_reach` (which means "no cap in any TASS knowledge base accounts for this"), reconciliation now checks `HasUndeclaredWrapperCaps(m)` — true if any `llm_execution` cap in the manifest has empty `Endpoints[]`. When the sentinel is set, unmatched egress is downgraded to `wrapper_gateway_undeclared`: informational, not alarming. The finding name is directly actionable: "add the gateway field to your `internal_llm_wrappers` entry." Once the operator does this and a re-scan runs, the cap gets its endpoint populated and the finding resolves to a normal Tier 1 match.

**Key invariant:** `wrapper_gateway_undeclared` findings do NOT write to `unanalyzed_endpoint_state`. The endpoint is not genuinely unanalyzed — a wrapper cap accounts for it (incompletely). Persisting it as unknown would pollute the endpoint state table with false positives that would re-surface even after the gateway is declared.

**Rejected:** a global downgrade of all unmatched egress whenever any wrapper exists. That would mask genuine unknown traffic (a third-party service with no cap in the manifest would silently downgrade alongside the wrapper's gateway). The current approach is still slightly over-broad in one edge case: two separate unknown egress targets observed in the same run, one of which is the wrapper's gateway, both get `wrapper_gateway_undeclared`. This is acceptable — the operator action (declare the gateway) resolves both, and the genuine unknown becomes visible again at the next reconciliation run after the gateway endpoint is populated.

**On how ZZ-1 survived write-side tests (see D-41, second corollary):** every test in this session verified that `Endpoints[]` was correctly populated by `ClassifyWrapperDeps`. None verified that `ExtractNetworkEndpoints` consumed those endpoints. `Endpoints[]` was written correctly and silently dropped by a category filter three functions downstream. The fix was real; the read path was never exercised. The reconciliation tests added in D-70 (specifically `TestReconcile_WrapperGatewayDeclared_MatchesExplicit`) are the end-to-end read tests that would have caught this before YY-1 shipped.

### D-71 · On-demand mitigation: current-state only; `--at` dropped for v1 · 2026-07-28 · T-10

T-10 exposes mitigation generation for any confirmed capability — not only on contract violation. The generator was already deterministic for the violation path (D-2); T-10 extends it to a cap-direct path.

**`ForCap(ctx, store, repoID, capID) MitigationData`** is the single shared resolve+generate path for all surfaces (CLI `tass mitigate`, API `GET /api/v1/mitigation/{cap_id}?repo_id=<N>`, future /graph detail view). No per-surface lookup or generation logic. This is the cross-surface guarantee (OQ-21 alignment): the same cap cannot produce different control artifacts depending on how you asked.

**Lookup uses `GetCapabilityMetadata`**, not `GetCapabilityByID`. `GetCapabilityByID` walks scan_results rows ordered by `scanned_at DESC LIMIT 1` — non-deterministic as new scans run. `GetCapabilityMetadata` is keyed on `(repo_id, cap_id)` with first-writer-wins for identity fields (Name, Category — D-43). The mitigation output is stable across scans because its inputs are stable.

**`--at` dropped for v1.** `capability_metadata` has no per-SHA history — it tracks last-seen state, not a log. Passing `--at <sha>` cannot reconstruct what the cap looked like at that SHA without lying (returning current-state data) or erroring (the SHA has no metadata row). Option (a) — lying — is a D-2 violation. Option (b) — erroring — adds CLI complexity for a feature that cannot be delivered honestly. `--at` is omitted. The CLI and API response reflect the current known state. OQ-21 (CBOM time-travel) already deferred this; T-10 aligns with it.

**`buildMarkdown` Rule guard:** the cap-path sets `Rule=""` (no violation context). `buildMarkdown` now guards `if ctx.Rule != ""` so the "Contract rule" table row is suppressed for cap-path output. Violation-path output is unchanged — all real violations have non-empty Rules. The golden test (`TestGenerateMitigations_ViolationGolden`) pins violation-path byte identity through the refactor.

**Cap-path test integrity (BBB-1/BBB-2):** golden files generated from the pre-refactor `GenerateMitigation` implementation and committed before any generator changes. `TestGenerateMitigationFromCap_CrossSurface_SnippetIdentical` asserts that `GenerateMitigationDataFromCap(cap).Snippet` appears verbatim inside `GenerateMitigationFromCap(cap)` — structural byte-identity, not just test-confirmed.

**Primary-location assumption (valid for v1; boundary for future types):** all five v1 mitigation types (Kubernetes NetworkPolicy, AWS IAM Policy, SQL GRANT, securityContext read-only FS, securityContext drop-caps) are process/capability-level controls, not call-site-level patches. The generated snippet is identical regardless of which specific call site triggered the cap — the location appears only in a contextualizing comment (`# Tass mitigation: ... detected at {{ .Location }}`), not in any policy logic field. Using `Locations[0]` is therefore valid: we are labelling the mitigation, not targeting a specific line. **This assumption must be re-examined for any future call-site-specific mitigation type** (e.g. "wrap this exact call with a timeout", "patch this specific invocation"). For that shape of mitigation, `Locations[0]` becomes "generated a fix for one of N call sites and silently ignored the other N-1" — a material omission, not a cosmetic label. Any future mitigation that references the call-site in policy logic (not just in a comment) must iterate `Locations`, generate one artifact per site, or explicitly document why one site is sufficient.

**CCC-1 determinism hole (found post-bank, fixed same session):** `capFromMeta` originally picked `Locations[0]` by array position. `capability_metadata.locations_json` is last-writer-wins and written in AST-walk insertion order, which can differ between re-scans of the same cap at the same call sites. Picking position `[0]` from an unsorted array is position-dependent: a re-scan in different AST-walk order produces a different primary location → different `Snippet` (Location is embedded verbatim in all five IaC templates via `{{ .Location }}`) → D-2 violation on a control artifact. The cross-surface test (AAA-2) cannot catch this: all three surfaces call `ForCap`, so they match each other even when `ForCap` is unstable across re-scans. Fix: in `capFromMeta`, copy and sort locations by `(File ASC, Line ASC)` — the Z-3 sort key already used in `verifier.go:381-386` for manifest snapshot stability — before picking `[0]`. `[0]` is now always the lexicographically first call site in source order, stable across any re-scan. Four new white-box tests in `forcap_internal_test.go` (package `mitigation`): location-order-independent, cross-scan Snippet identical, single-location unchanged, no-locations zero-value.

### D-72 · Transitive dependency coverage is honest-per-ecosystem, disclosed where absent · T-3

Direct-dependency detection is extended to transitive/indirect deps, but coverage differs by ecosystem and the gaps are **disclosed, not silently missed** (D-60 discipline):
- **Go:** `// indirect` requires in `go.mod` are now detected (closes AP-4 — they were silently skipped). Emitted at `Confidence: 0.70`.
- **Python / JS:** transitive deps aren't in `requirements.txt` / `package.json` — they need a lockfile. Parsed from `poetry.lock` / `package-lock.json` **if present**.
- **No lockfile:** a repo with dep files but no lockfile emits `GapTransitiveUnanalyzed` (a coverage gap keyed on *ecosystem*, not file path) rather than a false "complete."

**Why:** "complete accounting of reach" is the product's core claim, so a known transitive blind spot is disqualifying for the pitch — but claiming coverage you can't deliver is worse. The honest position is "cover what the manifest/lockfile exposes, disclose the rest." Full dependency-tree *resolution* when no lockfile exists (running a resolver) is deferred to a future task.

### D-73 · `GapTransitiveUnanalyzed` — a coverage gap keyed on ecosystem, not path · T-3 / DDD-1

A new `GapKind` for "transitive deps in this ecosystem were not resolved." It overloads the `Path` field to carry an **ecosystem token** (`"python"`, `"javascript"`) rather than a file path — because the gap is about an *absence* (the missing lockfile), so there's no real file to key it to. Deduped one-per-ecosystem-per-repo (a repo with 40 unanalyzed Python transitive deps emits one gap, not 40). Informational — no severity, no decision required. The `Path`-field overload is commented so nobody reads it as a real path.

### D-74 · Lockfile transitions are three distinguishable states, not one diff · T-3 / EEE-1 / FFF-1

Dependency diffing computes `head_set \ base_set` — but "empty base set" is ambiguous, so lockfile presence is classified into three transitions, each routed differently:

| Transition | Meaning | Routing |
|---|---|---|
| `present → present` | normal | set difference; new deps in head are novel, pre-existing subtract out |
| `absent → present` | **lockfile introduced** | ALL transitive deps route `baselined_unreviewed` (source `lockfile_introduction`), NOT `unreviewed_merged` |
| `present → absent` | **lockfile deleted** | re-emit `GapTransitiveUnanalyzed`; mark caps `evidence_lapsed`; do NOT treat deps as removed |

**Why `absent → present` baselines instead of alarming (EEE-1):** an existing repo that adds a lockfile for the first time makes its *entire pre-existing* transitive tree suddenly visible. Naïve set-difference (empty base → all novel) would flood `unreviewed_merged` with deps that have been installed and running for months — punishing the exact hygiene (adding a lockfile) the product should reward. Those deps are new to the *analysis*, not to the *repo*. The transition is semantically identical to firstrun's `source='init'` baselining, reached by a different path.

**Why `present → absent` lapses instead of removing (FFF-1):** deleting `poetry.lock` doesn't uninstall the deps — they're probably still running. But TASS can no longer *verify* their presence, so keeping them `confirmed` asserts a fact it can't check (the D-33 rule: don't assert a state the evidence no longer supports). They transition to "evidence lapsed" (an `evidence_lapsed_at` timestamp, migration 016), the coverage gap re-opens, and the mark **clears** if a lockfile is later re-introduced (measured → unmeasured → measured round trip).

### D-75 · `source='lockfile_introduction'` is a baseline source; classify via a predicate, not scattered literals · T-3 / GGG-1

The new source value means "pre-existing, newly analyzed" — semantically `init`-like for provenance. It must be treated as baseline everywhere `init` is treated as baseline. **Enforced by a single predicate `IsBaselineSource(source)` / `baselineSourcesSQL`**, not by repeating `source IN ('init', 'lockfile_introduction')` across N call sites.

**Why:** the grep for `source='init'` found **five** sites, not the two originally wired — and one (`GetBaselineCoverageGaps`) would have rendered the EEE-1 caps wrong in the CBOM despite correct routing. A new enum value that's "semantically the same as an existing one for most purposes" silently misroutes at every site the author didn't think of. One predicate = one definition of "these sources mean pre-existing," and no consumer can miss it. This is D-30 (derive, don't scatter) applied to an enum.

**Counter-case (D-47 widening, caught):** the predicate must NOT replace `='init'` at sites that reason about firstrun as an *event* rather than provenance. `CRSSeedingNeeded` answers "did firstrun run?" — widening it would suppress T-15 seeding for a repo with only `lockfile_introduction` rows and no `init` rows, silently leaving its AST/direct-dep caps unseeded. That site kept `='init'`. **Rule: provenance-classification sites use the predicate; firstrun-event sites use `='init'`.**

### D-76 · New external-format parsers must disclose parse failure, never default to empty · T-3 / HHH-2 / D-19

`poetry.lock` and `package-lock.json` are formats TASS doesn't control. A truncated / malformed / unexpected-schema lockfile is **pre-validated before `ScanRemote` sees it**: on parse failure, emit `GapTransitiveUnanalyzed` with the parse error as the reason and remove the file from the dep set, so the scanner's silent skip-on-parse-failure path is unreachable for lockfiles. Never return an empty dep set (reads as "no transitive deps" — false completeness), never abort the scan. This is D-19 ("an error must never default to absent") applied to every new parser on an uncontrolled format.

---

### D-78 · Tier 1 governance UI: three-kind visual hierarchy, worst-first; D-64 phantom-clean guard at the surface · 2026-07-30

The four governance states rendered in the dashboard and `/graph` view use **three distinct visual kinds**, not four uniform list items. The distinction is enforced by icon+label, not color alone — survives grayscale and monochrome print contexts:

| Kind | CSS token | Icon | Label | States |
|---|---|---|---|---|
| **SEVERITY** | `var(--amber)` | ⚠ | HIGH SEVERITY | `unreviewed_merged`, `unanalyzed_reach` |
| **CONTRADICTION** | `var(--crimson)` | ⊘ | VIOLATED | `reverted_present` |
| **STATUS** | `var(--blue)` | ⟳ | Scanning… / Awaiting first scan | `pending`, `in_progress`, `none+TotalScans==0` |

Rendered in three locations, each sorted contradiction-first then severity then status:

1. **Dashboard governance stat-card row** — installation-level totals; appears only when at least one count is nonzero
2. **Dashboard repo table Governance column** — per-repo inline pills
3. **Graph page governance findings section** — above the capability table; rows sorted worst-first

**D-64 phantom-clean guard:** the numeric capability count columns are *structurally suppressed* for any repo where `BaselineStatus == "pending" || "in_progress" || ("none" && TotalScans == 0)`. Zero is never displayed — the STATUS pill takes its place. The TT-1 sub-window (repo just installed: no baseline row yet, no scans at all) triggers via the `none && TotalScans == 0` branch. This closes the D-64 phantom-clean gap at the UI surface: a mid-baseline repo can never read as "clean with 0 capabilities." Suppression is structural — the column doesn't appear, not badged over.

**`unanalyzed_reach` is a reconciliation finding, not a CBOM state.** Stored in `reconciliation_findings` with `finding_type = 'unanalyzed_reach'`, drawn from each repo's most recent reconciliation run via a CTE. Renders as SEVERITY because production egress with no static account is the same risk class as an unreviewed merged capability — both represent reach that no human authorized.

**Three batch storage methods** added to avoid N+1 queries at dashboard load:

- `GetBaselineStatusByInstallation(ctx, installationID)` — LEFT JOIN on `scan_results WHERE scan_kind='baseline'`; repos with no baseline row return `'none'`
- `GetUnreviewedMergedCountByInstallation(ctx, installationID)` — correlated NOT EXISTS per repo; excludes `baselineSourcesSQL` (`source = 'init' OR source = 'lockfile_introduction'`)
- `GetUnanalyzedReachCountByInstallation(ctx, installationID)` — CTE finds latest reconciliation run per repo; counts `finding_type = 'unanalyzed_reach'`

**Why three kinds, not four.** Flattening VIOLATED and HIGH SEVERITY and Scanning… into a uniform list gives equal visual weight to a scan-in-progress and a capability that shipped to production with no authorization. The CISO's first move ("show me the problems") must surface above fold without filter interaction. The contradiction/severity/status vocabulary enforces triage order structurally at every rendering location.

**CSS token discipline:** `var(--amber)` and `var(--blue)` for foreground text; tinted hex only for card backgrounds (e.g., `#FFFBEB`). Foreground-as-hex drifts from theme; foreground-as-token is enforced. `.cbom-pill` base class with `--severity`, `--contradiction`, `--status` modifiers.

### D-79 · Gating invariant: contract violations unconditional, novel_capability opt-in, nothing else · 2026-09-04 · clarification of D-6

**Rule.** Exactly two things can gate a PR merge in TASS:

1. **Contract violation** — always gates. Cannot be opted out. Absent from the `block_on` schema enum precisely so that opting out is not expressible. [D-27]
2. **Novel capability** — gates *iff* the base-branch contract sets `enforcement.block_on: [novel_capability]`. Default OFF. [D-6]

Nothing else gates. Operational failures (stale SHA, coverage threshold breach) set `ConclusionFailure` but are re-run failures, not policy gates — the code is not being judged.

Priority order in `determineConclusion` (`internal/github/pipeline.go`): operational → contract violation → opt-in novel gate → success. First match wins. Confirmed against source 2026-09-04.

**Why this is a decision, not a doc-note.** The earlier phrasing "novel-but-permitted caps do not gate" (D-6 body) is true *for the default configuration* and false *for the opt-in*. A future session reading only the default-case sentence would incorrectly conclude that `block_on: [novel_capability]` was a stale schema field or a UI flag with no wired enforcement. D-79 is the canonical single sentence for future reference: **two gates, one unconditional, one opt-in, exhaustive.**

**How to apply.** Any external-facing description of TASS gating behavior must state both. The one-liner "TASS blocks PR merges only on contract violation" is accurate only for the default configuration and must be qualified when accuracy across the configured surface matters (procurement docs, product pages, CBOM narrative). The internal invariant file (`docs/invariants.md`) states both cases without a default qualifier.

**Why the opt-in exists (from D-6).** Some orgs want strictness. Removing the escape hatch would push those orgs off the product; leaving it unlabelled would train reflexive click-through under the default and produce the same failure mode the fuzz gate had (D-8). Making it opt-in preserves both audiences: the developer-friendly default and the strict-shop override, with the CBOM as the shared audit artifact.

---

### D-80 · BP-1: same-file capability deduplication — merge into Locations, not #N suffix · 2026-09-04 · retroactive

**Context.** When `ScanBytes` encounters the same capability ID (e.g., `ast:go:net/http:client:Post`) more than once in a single file, two options existed.

**Rejected: `#N` suffix.** Append a sequence suffix to create distinct IDs (`ast:go:net/http:client:Post#1`, `ast:go:net/http:client:Post#2`). This was the pre-fix legacy behavior.

**Why the suffix was rejected.** Manifests are keyed on capability ID. A baseline entry for `ast:go:net/http:client:Post` (un-suffixed) would never match `…Post#1`. Every rescan that produces a suffixed ID — triggered by refactoring one call site into two, or by any file ordering change in the walk — generates a *novel* capability against the un-suffixed baseline. This invalidates existing manifests silently and at scale: the scan result changes without any behavioral change in the code. The suffix is an identity field contaminated with a call-count.

**Taken: merge into `Locations`.** Keep a single ID; accumulate every call site into `Capability.Locations[]`. `Locations` is a detail field, not an identity field. Location count changes; the ID is stable.

**Implementation.** `byID map[string]int` (ID → index in caps slice) in `ScanBytes` (`internal/scanner/ast.go:165`). First occurrence: `capsByID[baseID] = len(caps); caps = append(caps, Capability{Location: loc, Locations: []contracts.CodeLocation{loc}})`. Second and subsequent: `caps[idx].Locations = append(caps[idx].Locations, loc)`. `appendLocation` deduplicates on `(File, Line)` before appending (`scanner.go`).

**Companion invariant.** The Locations slice always contains the primary Location (first occurrence's line number) as its first element. Test: `TestASTScanner_SameFileTwoCallsBothLinesInLocations` (`internal/scanner/ast_test.go`).

---

### D-81 · BP-2: enclosing function in RawEvidence — walk parent AST nodes · 2026-09-04 · retroactive

**Context.** `RawEvidence` should name the enclosing function — `"http.Post in func sendPayment"` rather than `"http.Post"` — so reviewers can locate the call site without opening the file.

**Rejected: cursor-based scope tracking.** A TreeSitter Query Cursor tracks scope as nodes are iterated. This requires maintaining a scope stack across the full node walk and handling closures, methods, and nested functions correctly. Complexity is high; the full walk was already in progress.

**Taken: walk parent nodes.** `enclosingFuncName(node *sitter.Node) string` walks the parent chain from the matched node up to 20 levels. First match on `function_declaration`, `method_declaration`, or `func_literal` is returned. Max-depth cap prevents infinite loops on malformed parse trees. On no match (top-level call), RawEvidence omits the `"in func"` suffix.

**Implementation.** `enclosingFuncName` (`internal/scanner/ast.go`, called from the capture-match loop).

---

### D-82 · BP-3: cross-file Locations population — byID map in scanner.go · 2026-09-04 · retroactive

**Context.** When multiple source files contain the same capability ID, the scanner must accumulate all call sites across files rather than replacing the earlier entry with the later one (last-writer-wins).

**Rejected: last-writer-wins.** The final file's `Capability` object replaces all prior entries for the same ID. Call sites from files processed earlier in the walk are silently dropped from the manifest. This is what the code did before the fix.

**Taken: `byID map[string]int` in scanner.go.** Same pattern as D-80 (same-file), extended to `ScanRemote`, `scanRepoAST`, and both `ScanDiff` code paths. `initLocations` seeds `Locations` from the primary `Location` before any cross-file merge so `appendLocation` always starts from a valid slice.

**Complementary to D-80.** D-80 handles same-file; D-82 handles cross-file. Together they make `Capability.ID` a stable global key regardless of call-site count or file distribution.

---

### D-83 · BP-4: LooksLikeEndpoint numeric-prefix gate — full label scan · 2026-09-04 · retroactive

**Context.** `LooksLikeEndpoint` was rejecting valid hostnames whose first label began with a digit (e.g., `1.api.example.com`, `0xdata.io`).

**The bug.** Early gate: `if h[0] >= '0' && h[0] <= '9' { return false }`. First character digit → immediately return false. A numeric first label is valid DNS and common in CDN hostnames and versioned API endpoints.

**Rejected: extend the early gate.** Tighten the condition to "first label is *entirely* numeric." Still requires scanning the first label.

**Taken: remove the early gate entirely.** Scan all dot-separated labels. Reject only if *every* label is numeric (after stripping a leading `v` — version strings). A hostname like `1.api.example.com` has non-numeric labels after the first and correctly passes.

**Implementation.** `LooksLikeEndpoint` (`internal/runtime/manifest.go:145`).

---

### D-84 · BP-5: matchGlob crosses `:` — DP wildcard for capability ID patterns · 2026-09-04 · retroactive

**Context.** Contract rules can match capabilities by glob pattern. Capability IDs use `:` as their separator (`ast:go:net/http:client:Post`). The prior implementation used `path.Match`, where `*` cannot cross `/`. Substituting `:` for `/` would let patterns match, but `:` appears in both the ID separator position and in URL hostname globs — the two uses are not distinguishable by substitution alone.

**Rejected: replace `:` with `/` before matching.** Fragile. A pattern like `*.openai.com` would be mutilated. A pattern like `aws:*` translated to `aws/*` would work but only by accident.

**Taken: DP-based wildcard where `*` crosses any character.** `matchGlob(pattern, text string) bool` implements a standard DP wildcard match (`dp[i][j]` = "pattern[:i] matches text[:j]") where `*` expands to any sequence of any bytes. Delegate to `path.Match` only when the pattern contains `/` but not `:` (pure URL hostname globs). `matchesAny` calls `matchGlob` on capability Name, ID, and RawEvidence.

**Implementation.** `matchGlob` (`internal/contract/contract.go:16–57`).

---

### D-85 · Locations initialization bug — first-occurrence branch missed seeding · 2026-09-04

**Bug.** `ScanBytes` created the first-occurrence `Capability` struct with `Locations` unset (nil). When a second occurrence arrived, `append(nil, loc2)` produced `[loc2]` — discarding loc1. The existing tests only checked `len(Locations)` against additional-location count (not total), so the first call site's line number was silently lost.

**Fix.** Add `Locations: []contracts.CodeLocation{loc}` to the first-occurrence struct literal (`internal/scanner/ast.go:184`). One line.

**Why `initLocations` in scanner.go couldn't fix it.** `initLocations` gates on `len(c.Locations) == 0`. After the second occurrence append, `len == 1` (only loc2). initLocations never fires. The seed must happen at creation.

**Tests.** Three existing tests updated to expect correct totals (both call sites, not just additional ones). New test `TestASTScanner_SameFileTwoCallsBothLinesInLocations`: two `http.Post` calls at lines 6 and 7 → asserts `len == 2` AND both specific line numbers present.

---

## 4. Task status

| ID | Task | Status |
|---|---|---|
| T-0 | `architecture.md` → v0.3 | ✅ merged · ⚠ see §5 OQ-1 |
| T-1 | AP-3 sentinel error in `gitShowFile` | ✅ merged |
| T-1b | Sentinel parity in Contents API fetch path | ✅ merged · OQ-7 closed |
| T-2 | AP-1 base-branch AST comparison | ✅ merged |
| T-4 | Novel capabilities stop blocking | ✅ merged |
| T-4b | Review-state model (CRS, unreviewed surfaces) | ✅ merged |
| T-5 | Delete Dynamic Red-Team check | ✅ merged |
| T-6 | Delete AI-signature detection | ✅ merged |
| T-15 | Manifest read → SQLite union | ✅ merged |
| T-16 | `capability_metadata` table + backfill | ✅ merged |
| I-8 | Remove manifest commit; reconstruct from SQLite | ✅ merged |
| T-7 | CBOM export (+ OQ-7 persist CoverageGaps, + OQ-14 baselined_count) | ✅ merged · OQ-7 and OQ-14 closed |
| T-3 | AP-4 indirect dependencies | ✅ merged · D-72…D-76, D-77 |
| T-8 | LLM egress classification → contract | ✅ merged · D-67, D-68, D-69, D-70 |
| T-9 | Layer 2 promotion + AP-2 / AP-5 | ✅ merged · D-56, D-57 |
| T-10 | Mitigation on demand | ✅ merged · D-71 |
| T-11 | `tass ingest claude-security` | ✅ merged · D-58, D-59 |
| T-12 | Naming cleanup | ✅ merged |
| T-13 | Layer 3 conformance — see `docs/layer-3-conformance.md` | ⬜ sketch, after T-9 |
| T-14a | Firstrun coverage-gap disclosure (60-file cap + unsupported languages) | ✅ merged · D-60, D-61 |
| T-14b | Firstrun cap raised 60→500; async baseline with status lifecycle; remainder disclosed as coverage_gaps | ✅ merged · D-62, D-63, D-64, D-65 |
| T-14c | True full coverage: checkpoint-resume, rate-limit budgeting, unbounded-with-throttle | ⬜ deferred |

**T-0 → T-4 was the minimum viable repositioning. T-7 is the tentpole deliverable.** All structural tasks complete; T-12 merged. Deferred: T-13 (Layer 3 conformance), T-14c (true full coverage — see OQ-23). Tier 2 governance UI (sortable table, filter-to-worst) noted as follow-up. D-56 + D-57 are the standing guard rails for any future reconciliation extension. D-60 + D-61 govern coverage-gap disclosure and the language-boundary maintenance rule. D-62 + D-63 govern T-14b scope and the which-500 selection invariant. D-64 + D-65 govern the async baseline lifecycle and concurrency model. D-66 is the general principle: sync invariants must be explicitly reconstructed when work goes async. D-67–D-70 govern T-8: two-pass LLM classification (`ClassifyLLMCaps` URL-literal path, `ClassifyWrapperDeps` dep-module path), reclassify-on-next-scan semantics, firstrun nil-contract limitation, and the two-tier T-9 reconciliation model for wrapper caps (gateway declared → explicit match; gateway undeclared → `wrapper_gateway_undeclared`). D-71 governs T-10: on-demand mitigation via `ForCap` single path, `GetCapabilityMetadata` for deterministic lookup, `--at` dropped for v1, golden-file test integrity for violation-path byte identity. D-72–D-76 govern T-3: honest-per-ecosystem transitive coverage, `GapTransitiveUnanalyzed`, lockfile-transition three-state routing, `IsBaselineSource` predicate, external-format parser pre-validation. D-77 is the unmeasured-≠-absent general principle. D-78 governs the Tier 1 governance UI: three-kind visual hierarchy (SEVERITY/CONTRADICTION/STATUS), batch storage methods, D-64 phantom-clean guard at the surface. T-14b is "bounded + disclosed" not "full coverage" — the claim is "covers up to 500 source files; remainder disclosed as coverage_gaps."

---

## 5. Open questions

**OQ-1 · Are spec defects C-1 through C-4 fixed?** ✅ *closed T-2 — all four fixed in architecture.md*

- **C-1** §2.6: exit code corrected — `0` for novel-but-permitted caps (I-7), `1` for contract violations, `--strict` restores `1` for any novel cap. ✅
- **C-2** §2.7: `ExtractNetworkEndpoints` now specifies the `endpoints: []string` field (D-12); evidence-field scraping removed. Appendix A AP-5 corrected to the same. ✅
- **C-3** §4.4 step 3: orphan `action_required → success` transition removed; finalization cycle does not change Check Run state. ✅
- **C-4** §4.4: `tass init --from-db` → `tass export-cbom`; `GET /api/cbom/export` → `GET /api/v1/cbom/export`. ✅

**OQ-2 · Does the `nil, nil` pattern exist in the Contents API path?** → T-1b answers this. Do not assume absent; AP-3 names `scanner.go` because that is where it was observed, not because it is unique.

**OQ-3 · Transitive dependency coverage.** `requirements.txt` and `package.json` do not list transitive deps at all. Proper coverage needs lockfile parsing (`poetry.lock`, `package-lock.json`, `requirements.lock`). Deferred out of T-3 deliberately. Until then the gap must be *disclosed* in scan output rather than silently absent — a governance tool with an undisclosed blind spot is worse than one with a documented one.

**OQ-4 · SQLite single-writer ceiling.** I-3 permits one writer process. Fine now; becomes a scaling question in enterprise procurement. Not urgent, will be asked.

**OQ-5 · Renamed files break the base-branch comparison.** ✅ *closed T-2*

GitHub's Files API returns `filename` as the **new** name for a renamed file and the old name in `previous_filename`. Head fetches therefore succeed. Base fetches of `filename` at `baseSHA` **404**, because at base the file had a different name.

Fix (T-2): `PRFile.PreviousFilename` added. `FetchBaseSourceFiles` checks `f.Status == "renamed"` and fetches base content at `f.PreviousFilename`, stores result keyed by `f.Filename`. Extension changes (e.g. `.py → .go`) record `GapNotCompared` and treat all head caps as novel. See D-23.

**OQ-6 · No ref validation exists for the HTTP fetch path.** ✅ *closed T-2 — documented as accepted risk*

The Contents API returns 404 for both "this file doesn't exist at this SHA" and "this SHA doesn't exist," so D-13's elimination argument has no HTTP analogue. The base SHA arrives raw from the webhook body. If a force-push invalidates it between webhook fire and pipeline execution, every base fetch returns `ErrObjectNotFound` and the pipeline reads every file as new in the PR (D-19, case 3).

Resolution (T-2, **revised at T-4b by K-1**): originally recorded as accepted risk — a stale base SHA makes all head caps appear novel, safe by over-inclusion. **K-1 reopened this:** empty-set caching (shipped in the same task) made the risk durable. A stale SHA → every base fetch 404s → indistinguishable from "new file" → `[]` cached under `(repo_id, base_sha, path, rules_hash)`. Since `base_sha` doesn't change across `synchronize` events, every later push hits the poisoned cache — warm path, no HTTP, no self-correction — reporting every capability as novel for up to 30 days. That is AP-1, durable, and the deferral condition was unmeetable (the failure is indistinguishable from a large PR). **Fix (zero API calls):** the PR Files API already carries `Status` — an `added` file 404ing at base is expected and cacheable; a `modified` file 404ing at base is a contradiction (GitHub says it existed and changed), so record `GapNotCompared`, do not cache, and count toward the stale-SHA operational signal. Strictly better than the `ValidateCommitSHA` call originally contemplated.

**OQ-7 · `CoverageGaps` is in-memory only.** ✅ *closed T-7 — coverage_gaps table persisted; CBOM includes gaps per D-20*

T-1b populates `ScanResult.CoverageGaps` per scan and renders it in the PR comment and check summary, but does not persist it. Consequence: the dashboard, `/api/v1/graph`, and the CBOM export all present scans as complete when they were not.

D-20 requires disclosure in output; an ephemeral disclosure satisfies the letter and not the intent. The CBOM is the audit artifact (D-4), so a gapless CBOM generated from gap-carrying scans is an artifact that misrepresents its own coverage.

Fix: persist `CoverageGap` rows alongside `scan_results`, expose on `/api/v1/graph`, include in the CBOM export. Implemented in T-7. T-14a extended this: firstrun now emits coverage gaps for cap-exceeded files and unsupported-language files (D-60), and `BuildCBOM` unions baseline + PR scan gaps (D-60, baseline-wins dedup).

**OQ-8 · Repo-wide `nil, nil`-on-error sweep.** Per D-19, the pattern has appeared three times in two tasks. T-1 and T-1b fixed the instances they touched. Nobody has grepped the whole repo for `return nil, nil` (and multi-value equivalents) on error branches. Worth doing once, as its own small task, rather than discovering the fourth instance in production.

**OQ-10 · `GetCapabilityByID` full-scan cost has no index.** ⚠ *revisit when it hurts*

The query uses `json_each(capabilities_json)` + `json_extract(value, '$.id') = ?`, which requires a full scan of `scan_results` × every capability in each row's JSON blob — O(n × caps_per_row). At current scale (seed data, single installation) this is negligible. No index is added because `capabilities_json` is a TEXT blob and SQLite has no JSON path index. If query latency becomes observable at production scale, the fix is a dedicated `capabilities` table (separate design decision, not a T-7 incidental). No action until measured.

**OQ-11 · "Removal in progress" status.** *(open, low priority)*
Someone who clicks Revert meaning "I'll remove this next sprint" gets relentless `reverted_present` re-surfacing — correct and uncomfortable. A `removal_in_progress` state with an optional target PR may be warranted. Not T-4b, not T-4c; post-CBOM design.

**OQ-12 · Bulk review path for `baselined_unreviewed`.** *(open — count ships without a verb)*
T-4b surfaces `baselined_count` but the verify flow is scan-scoped, so a CISO can see 31 baselined caps and has no way to clear them. Accepted deliberately as demand validation, with the API honest about it (`baselined_review_note: "no review path available in this version"`). A dashboard bulk confirm/revert path (`/graph` or dedicated) is the follow-up.

**OQ-13 · Periodic full-repo CRS population.** *(open — the reliability fix for `reverted_present`)*
PR scans are diff-scoped, so a capability in an untouched file is never observed and `reverted_present` fires only if someone happens to touch that file again. This is the mechanism that makes it reliable rather than opportunistic. firstrun already does a full-repo scan; the machinery exists. Natural companion to T-9's scheduled work.

**OQ-9 · `reverted` status is a permanent silencer.** ✅ *closed T-4b by D-33*

§2.5 made any manifest ID non-novel regardless of status, so a capability marked `reverted` but never deleted from code would never surface again while still running — inverting the persistent-negative-attestation semantics.

**Resolution (D-33):** `reverted_present` — a **derived** state, manifest `reverted` + CRS `last_seen_at` later than the revert decision. Neither of the options originally sketched here (re-surface-as-novel, or a `reverted_pending` status) was taken; both were superseded by deriving the contradiction from observation facts. Rendered as its own row in the PR comment, CBOM, and SIEM aggregate. **Not a blocker for T-7** — the CBOM renders the existing derived state; no `manifest.Diff` change.

**OQ-14 · `baselined_count` in the CBOM/SIEM aggregate.** ✅ *unblocked by T-15, lands in T-7*

`baselined_unreviewed` caps (`auto_detected` in the manifest, no decision) must be counted separately in the export — disclosed as capabilities with `authorized_by: null`, not folded into `confirmed`. Deferred from T-4b until a single manifest source existed; T-15 established that (D-37), so the count is derivable from the union. Implemented in T-7.

**OQ-16 · Missed `pull_request.closed` webhook has no reconciliation path.** ⚠ *after T-7*

If the `closed` webhook is missed — delivery failure, downtime, app installed on an already-open PR — `pr_merged` stays `0` permanently, the merged PR's decisions never enter the known set, and no merge snapshot is built. Safe direction (over-inclusive) but permanently degraded. Proposed lazy reconcile: on the next scan for a `(repo_id, pr_number)`, query the GitHub PR state API and backfill `pr_merged`.

**OQ-17 · Should `manifest_history` become a per-scan ledger?** *(open)*

Currently written only on completed review cycles / merge snapshots, which is why it could not serve as the union's read path (X-3). A derived per-scan snapshot would give a genuine audit ledger. Additive; does not block anything. Tension with D-30: a projection that must stay in sync is exactly what observations-only avoids.

**OQ-18 · SQLite single-writer under merge-snapshot load.** *(low priority)*
Superseded framing of OQ-4 now that merge snapshots write synchronously — confirmed negligible (D-46), but the single-writer ceiling remains the enterprise-scale question.

**OQ-19 · The `tass init` / firstrun "no SaveScan" root cause.** ✅ *closed 2026-07-27 — D-52 … D-55*

Root cause fixed: `firstrun.processRepo` now calls `SaveBaselineScan` + `SaveScanCapabilityIDs` after `PopulateCRS("init")`. Three correctness gains: (1) T-9 Layer 2 reconciliation is unblocked — baseline scan record exists; (2) `tass_since` now populates for firstrun-only repos; (3) `CRSSeedingNeeded` correctly returns `hasScans=true` (was `false`). Zero compensations removed — all FF-1 routing invariants serve `baselined_unreviewed` vs `unreviewed_merged` distinction, not just the missing-scan workaround. Known limitation: re-init split-brain on CRS/metadata (D-55), deferred to T-14.

**OQ-20 · `grep allDecided` and audit pre-T-4 invariant assumptions.** ✅ *closed 2026-07-27 — D-56*

Full site map completed. Two STALE entries fixed: `verifier.go:87` error string ("fully verified" → "all novel capabilities decided") and `GetStats` doc comment warning against using `TotalCaps` as an authorization denominator. Authorization proof chain for T-9 logged as D-56. No BROKEN findings. T-9 may proceed; read D-56 first.

**OQ-21 · CBOM time-travel (`at=<sha>`) is deferred.** *(open, low priority)*

The export derives live from the current union, so it cannot easily reconstruct historical state at an arbitrary SHA. A point-in-time CBOM ("what did this repo's capability surface look like at commit X") would need either a per-scan snapshot ledger (OQ-17) or replaying decisions up to a timestamp. Deferred; note it in the API docs so the absence is deliberate rather than surprising.

**OQ-22 · `SaveBaselineScan` uses `INSERT OR IGNORE`, which masks all constraint violations, not only baseline-uniqueness.** *(open, low priority — correct today, latent hazard)*

`SaveBaselineScan` (`storage.go:812–829`) uses `INSERT OR IGNORE` to make re-init a silent no-op against `idx_one_baseline_per_repo`. This is correct for the current schema. The hazard: `INSERT OR IGNORE` swallows **every** constraint violation on the row — not only the baseline unique index but also NOT NULL, the `scan_kind` CHECK, FK, and type-coercion failures. `SaveBaselineScan` writes several constrained sentinel values (`pr_merged=NULL`, `scan_kind='baseline'` under a CHECK, `status=StatusVerified`). If a future edit introduces a bug violating one of those, `INSERT OR IGNORE` silently drops the row and firstrun reports success with no baseline written — resurfacing OQ-19 invisibly.

`ON CONFLICT(idx_one_baseline_per_repo) DO NOTHING` scopes the no-op to only the baseline-collision case, letting other constraint violations surface as errors. Prefer it if `SaveBaselineScan` is ever touched. Same shape as the KK-1 lesson: the broad primitive swallows more than the narrow case needs.

**Not worth reopening OQ-19 for.** Correct for today's schema; the failure mode requires a future constraint-violating bug to activate. Logged so that bug, if it ever lands, is diagnosable in one read.

**OQ-23 · Baseline file selection is path-order, not priority-order.** *(open, feeds T-14c)*

The 500-file ceiling selects by path-lexicographic order (D-63). A repo's most security-relevant files (core service handlers, auth) may sort past 500 while vendored/test code sorts under it — so the scanned 500 may be the *least* important 500. Honest (disclosed via `coverage_gaps`) but lower-value than it looks. T-14c should consider prioritized selection (entry points, non-vendored, recently-changed first) rather than raising the ceiling alone.

**OQ-24 · firstrun LLM baseline is silent about internal-gateway repos.** *(open, feeds T-8b or T-14c)*

firstrun scans with nil contract → built-in 12 LLM hosts only → a repo using exclusively an internal gateway shows zero `llm_execution` caps in the baseline CBOM (D-69). No coverage gap, no CBOM note explains the absence. The disclosure mechanism requires a new coverage-gap kind (`GapLLMClassificationLimited`) or a CBOM metadata field (`classification_notes`). The workaround (add `llm_egress` + re-scan) exists but is undocumented in the UI. Fix in T-8b or alongside T-14c.

---

## 6. Rejected options

Settled. Point sessions here rather than re-arguing.

| Rejected | Why | Ref |
|---|---|---|
| Stderr string matching to classify git failures | gettext-translated, reworded across versions, locale-dependent | D-13 |
| Scanning `Locations`-adjacent evidence for endpoints | Fuzzy matching over unstructured text, in the one system whose value is determinism. Contradicts §2.5 | D-12 |
| Templating `.scm` files from contract config | Predicates compile at load time; makes rule loading nondeterministic and untestable | D-11 |
| Feature-flagging the fuzz gate rather than deleting | Dead code paths become things future sessions must reason about. Git has the history | D-8 |
| `tass init --from-db` for export | `init` bootstraps by scanning; overloading it is a different verb wearing the same name | C-4 |
| `GET /api/cbom/export` | Unversioned route in a `/api/v1/*` API | C-4 |
| Keeping the AI-generated code badge | Trivially spoofed signals, ages to zero, occupied prime output real estate | D-9 |
| Competing on vulnerability discovery | Unwinnable against multi-agent reasoning; lane is occupied | D-3 |

---

## 7. Corrections

Errors in prior guidance, kept so nobody re-derives them.

**X-1 · "T-2 depends on T-1" was wrong as originally scoped.** The work order asserted the dependency from Appendix A without checking which fetch path the PR pipeline actually uses. `gitShowFile` shells out to `git show` and serves the local CLI; the webhook pipeline fetches via the **GitHub Contents API** (§4.1 steps 5–9). Fixing the scanner alone left the failure mode fully live on the path that matters most. **T-1b exists because of this error.**

**X-2 · Early critique claimed TASS had no fleet view.** It does — `/graph`, keyset-paginated, blast-radius SVG, `/api/v1/graph` built for SIEM polling. The critique was based on the walkthrough document, which never mentioned it. Recorded because it is the clearest evidence for D-1: the product was consistently under-described relative to what was built.

**X-3 · The S-1 plan was circular.** The proposal was to switch the pipeline's manifest read to `manifest_history` — inside T-7, the task that deletes `commitManifest()`, the sole writer of `manifest_history`. The table would have frozen at its last pre-T-7 snapshot and every confirmed capability would have become novel again: the exact failure S-1 was raised to prevent, arriving through its own fix. Caught by asking directly whether snapshots are written per scan or per commit. Nobody had checked. Resolved by D-37 (derive from the union, not the projection).

**X-4 · "Keep `SaveManifestSnapshot`, delete only the push" was wrong.** Looked like a clean separation; accumulation depends on the write-back (D-40). The snapshot had to be rebuilt from the SQLite union.

**X-5 · The T-15 seeding condition was too narrow.** "`GetKnownCapIDs` empty AND repo has prior scans" misses a repo that ran firstrun pre-T-4b **and has had decisions since** — the union returns non-empty, seeding never fires, the `auto_detected` baseline stays permanently absent. Condition must be on the missing half: prior scans exist AND zero `source='init'` rows.

**X-6 · Several deferrals rested on false premises.** T-4b's SLA deferral cited cross-repo schema cost (T-4 had just done exactly that, additively, for free). T-5's index deferral cited a T-7 schema restructure not in T-7's scope. T-4's backfill decision cited unavailable pipeline context that is in fact stored. Every conclusion was right; three of the stated reasons were not. **A correct conclusion resting on a false premise gets re-litigated the moment someone checks the premise** — state the real reason.

**X-7 · The T-16 backfill could not cover init-baselined caps.** The migration reads `capabilities_json` (scan history), but firstrun writes no scan record, so init-baselined caps aren't there. Metadata for that population is recovered through the **seeding path** (`maybeSeedCRSFromManifest` → `SeedCRSInit`, which writes both CRS and metadata rows), not the migration. Boundary: migration backfill = scan-history caps (confirmed/reverted); seeding = init caps. Root cause tracked as OQ-19.

**X-8 · The CBOM export must NOT read `manifest_history` (T-7 planning, EE-1).** A stale-log re-plan proposed reading the last snapshot as authoritative current state — the S-1/X-3 error again. `manifest_history` lags between merges and for repos with open PRs; the CBOM is the auditor-facing artifact where staleness is least acceptable. The export re-derives live from the SQLite union per request (D-37, D-30). Recorded because it is the clearest evidence that **a stale decision log is not documentation — it is the guardrail that stops corrected work being silently undone.**

---

## 8. Changelog

| Date | Change |
|---|---|
| 2026-07-23 | Document created. D-1 … D-18, OQ-1 … OQ-4, X-1, X-2. T-0 and T-1 merged. |
| 2026-07-23 | T-1b plan review. Added D-19 (failure never defaults to absent), D-20 (coverage gaps disclosed), D-21 (`pkg/errs`), OQ-5 (renames break base comparison), OQ-6 (no HTTP ref validation). |
| 2026-07-23 | T-1b merged. Added OQ-7 (CoverageGaps not persisted, blocks T-7), OQ-8 (repo-wide `nil, nil` sweep). T-2 started. |
| 2026-07-23 | T-2 pre-work: OQ-1 closed — C-1 through C-4 fixed in architecture.md. Added D-22 (base subtraction in scanner before manifest.Diff), D-23 (ScanDiff rename handling via --name-status -M), D-24 (CoverageGap.Kind: not_scanned vs not_compared), D-25 (operational failure threshold on not_scanned gaps only), D-26 (rules hash on ASTScanner for cache key stability). |
| 2026-07-23 | T-2 merged. AP-1 fixed: `novel = caps(HEAD) − caps(BASE) − caps(manifest)`. `ScanRemote` gains `baseSources` + `baseCapIDsOverride` params. Pipeline steps 5b/5c/8b added. `CoverageGap.Kind` split (`GapNotScanned` / `GapNotCompared`). `base_cap_cache` table (migration 007). `ASTScanner.RulesHash` + `LoadRulesResult`. `PRFile.PreviousFilename` for renames. OQ-5 and OQ-6 closed. Architecture.md → v0.4. |
| 2026-07-24 | T-4 merged. Novel-but-permitted caps stop blocking merges. `determineConclusion` extracted from pipeline step 12. `Contract.Enforcement.BlockOn` + `BlocksOnNovelCap()` added. `contract_violation` absent from schema enum (D-27). `CheckSummary` gains `blocking bool` param. `PolicyFailureTitle` and `OperationalFailureTitle` added. I-7 rewritten: POLICY / OPERATIONAL / OPT-IN categories. T-4b added to task table (D-28). OQ-9 opened: `reverted` as permanent silencer, blocks T-7. Architecture.md → v0.5. |
| 2026-07-24 | T-6 merged. AI-signature detection deleted (D-9). `ai_detect.go` + `ai_detect_test.go` deleted. `CommitListEntry`, `CommitDetail`, `CommitGitAuthor`, `GitHubAuthor`, `PRUser`, `Additions`, `Deletions` removed from events.go. `FetchPRCommits` removed from fetch.go. `PRAuthorLogin` + `PRLinesChanged` removed from `ScanRequest`. Pipeline step 10b (AI detection) deleted. `RenderComment` variadic `ai ...AISignal` param removed. AI badge section removed from PR comment. Architecture.md → v0.7. |
| 2026-07-24 | T-5 merged. "TASS: Dynamic Red-Team" Check Run deleted. `fuzz_check.go` and `fuzz_check_test.go` deleted. `RequiresFuzzing` removed from `Capability` (D-29: blob field, no migration). Fuzz-required PR comment section removed. Pipeline creates exactly one check run per run (N-3 verified by e2e assertion). `GenerateFuzzStub` rewired as `tass fuzz-stub <id>` CLI and `GET /api/v1/fuzz-stub/{capability_id}` API. `GetCapabilityByID` added to Store interface (exact `json_each` match, OQ-10 opened). `ErrCapabilityNotFound` added to `pkg/errs`. Release note: if any repo has "TASS: Dynamic Red-Team" as a required branch protection check, remove it before deploying — no live external installs confirmed (branch protection scan clean). Architecture.md → v0.6. |
| 2026-07-24 | T-4b merged. Review-state model. D-30 … D-36 added. `capability_review_state` (migration 008), `AllHeadCapabilities` (pre-subtraction, `json:"-"`), `PopulateCRS`, `/api/v1/unreviewed`, dashboard review-pressure card. Six-state model (novel_new/novel_resurface/confirmed/reverted_present/reverted_not_observed/baselined_unreviewed). `source` + `last_seen_source` split. Anonymous decision → hard 401. `ReviewerEmail` → `ReviewerLogin`. **OQ-9 closed (D-33).** OQ-6 reopened and fixed (K-1). OQ-10 … OQ-15 opened; OQ-15 promoted to T-14. |
| 2026-07-24 | T-15 merged. D-37 … D-41 added. Manifest read switched from repo file to SQLite union (`GetKnownCapIDs`). `pr_merged` three-state column (migration 009), `pull_request.closed` handler sets it, seeding path for pre-T-4b baselines. `pr_merged` filter applied to all state-derivation and stats queries; audit-trail reads left unscoped with merge state as a displayed column. X-3 … X-6 recorded. |
| 2026-07-24 | T-16 merged. D-42, D-43 added. `capability_metadata` table (migration), identity/current-state split write policy, deterministic `MAX(scanned_at)` backfill. X-7 recorded (init-cap metadata via seeding, not migration). |
| 2026-07-25 | I-8 merged. D-44, D-45 added. `commitManifest` deleted; `buildManifestSnapshot` derives from the SQLite union with deterministic double-sort. `ManifestCommitted` → `ManifestSnapshotted`. Fourth precedence branch (`auto_detected`) made load-bearing post-T-4. X-4 finalised. |
| 2026-07-26 | Merge-snapshot correctness. D-46 (sync-by-necessity + cost analysis), D-47 (widening-a-source hazard) added. CC-1 revert→`auto_detected` race closed by removing the goroutine. DD-1 latency confirmed 3 orders of magnitude under the webhook timeout. OQ-16 … OQ-20 opened. T-7 next; X-8 recorded during its planning (CBOM re-derives, never reads `manifest_history`). |
| 2026-07-27 | OQ-19 closed. D-52 … D-55 added. `scan_kind` column + partial unique index (migration 012). `pr_merged=NULL` on baseline (D-53). `SaveBaselineScan` dedicated method, `SaveScan` plain INSERT unchanged (D-54). Re-init split-brain deferred to T-14 (D-55). `firstrun.processRepo` wired. Three query guards added (`GetCoverageGapsByLatestMergedScan`, `GetRecentScans`, `GetUnreviewedMergedCapIDs`). Six tests: routing invariant, path-8 guard, tass_since, CRSSeedingNeeded branch flip, re-init no-op, PR duplicate errors. |
| 2026-07-27 | OQ-20 closed. D-56 added: full authorization proof chain and HOLDS/STALE site map for T-9. Two STALE sites fixed: `verifier.go:87` error string (pre-T-4 "fully verified" language removed), `GetStats` doc comment warning against using `TotalCaps` as authorization denominator. No BROKEN findings. |
| 2026-07-27 | OQ-19 Phase 2 verified clean (migration sequence 010→011→012 correct; `SaveBaselineScan` is real, not a stub). OQ-22 opened: `SaveBaselineScan`'s `INSERT OR IGNORE` masks all constraint violations, not just baseline-uniqueness — latent hazard, prefer scoped `ON CONFLICT` if touched. |
| 2026-07-27 | T-9 merged. D-57 added: signal-suppression expiry principle + empty-field checklist. `Endpoints []string` added to `contracts.Capability` and `manifest.ManifestEntry`. Migration 013: `endpoints_json` on `capability_metadata`, `reconciliation_runs`, `reconciliation_findings`, `unanalyzed_endpoint_state`, `unanalyzed_dispositions` tables. Two-pass match (AP-5 / LL-4): explicit `Endpoints[]` first (`MatchSource="explicit"`), scraper fallback (`MatchSource="scraped"`). `ReconcileWithStore` in `internal/runtime/reconcile.go`. `DispositionExpired` (NN-1/NN-2). `tass reconcile` CLI. `POST /api/v1/reconcile/disposition` with hard 401 for anonymous (D-36). Six tests: unanalyzed_reach classification, benign suppress + expiry, match_confidence explicit vs scraped, DNS-failed clustering, anonymous 401, append-only audit trail. `go build && go test ./...` clean. |
| 2026-07-27 | T-14a merged. D-60, D-61 added. `collectSourceFiles` returns `[]contracts.CoverageGap` directly; emits cap-exceeded gaps (`GapNotScanned/"source file not fetched (firstrun 60-file cap)"`) and unsupported-language gaps (`GapNotScanned/"unsupported language: TypeScript"`). `scannableExts` mirrors `extToLang` exactly; `.ts` moved to `unsupportedLangExts`. `GetBaselineCoverageGaps` added to Store (baseline-only query, `scan_kind='baseline'`). `BuildCBOM` unions baseline + PR scan gaps, baseline-wins dedup by path. `TestBaselineScan_SamePathBothGaps_BaselineWins` confirms dedup order and NotScannedCount. Decision log consolidated: delta-4 deleted (delta-3/5 absent, content already in canonical); D-21 repositioned from after D-59 to between D-20 and D-22. OQ-7 closed. |
| 2026-07-28 | T-8 merged (banked after ZZ-1). D-67, D-68, D-69, D-70 added. Two-pass LLM classification in pipeline: (1) `ClassifyLLMCaps` — `llm_http_client.scm` broadened (hostname predicate removed, `.` anchor added for first-arg-only capture), `EndpointCapture: "url"` in meta.yaml populates `Capability.Endpoints`, Go-side filter retains only caps with endpoint matching built-in defaults or `llm_egress` hostname globs; (2) `ClassifyWrapperDeps` — reclassifies Layer 0 dep caps matching `internal_llm_wrappers` module patterns as `llm_execution`. `InternalLLMWrappers` changed from `[]string` to `[]LLMWrapper{Module, Gateway}` (YY-1/YY-2 fix). `IsLLMEndpoint` no longer checks `InternalLLMWrappers` — package paths are not URL hostnames (YY-2). `ClassifyWrapperDeps` populates `Endpoints: [w.Gateway]` when gateway declared (YY-1). `contract.schema.json` updated: `internal_llm_wrappers` is array-of-objects with required `module`, optional `gateway`. T-9 two-tier wrapper resolution (D-70): `ExtractNetworkEndpoints` extended to include `CatLLMExecution` caps in Pass 1 (Pass 2 skipped — module paths aren't hostnames); `HasUndeclaredWrapperCaps` sentinel; unmatched egress downgrades to `wrapper_gateway_undeclared` (informational) rather than `unanalyzed_reach` (alarming) when an undeclared wrapper cap exists; `wrapper_gateway_undeclared` findings do NOT write to `unanalyzed_endpoint_state`. Reclassify-on-next-scan documented (D-68). firstrun nil-contract limitation documented (D-69); OQ-24 opened. 29 new tests across `internal/contract` (20: `IsLLMEndpoint`, `ClassifyLLMCaps`, `ClassifyWrapperDeps` including 2 gateway tests), `internal/runtime` (9: `ExtractNetworkEndpoints` LLM cap with/without gateway, `HasUndeclaredWrapperCaps`, 4 reconciliation wrapper classification tests). `go test ./...` clean. |
| 2026-07-29 | CCC-1 fix. `capFromMeta` (T-10) picked `Locations[0]` by array position; `locations_json` is last-writer-wins in AST-walk order, which differs between re-scans → different primary location → different Snippet → D-2 violation on a control artifact. Fix: sort a copy of `Locations` by `(File ASC, Line ASC)` (Z-3 sort key) before picking `[0]`. Cross-surface test (AAA-2) could not have caught this — all three surfaces call `ForCap` so they match even when `ForCap` is unstable across re-scans. Added `TestCapFromMeta_LocationOrderIndependent` and `TestCapFromMeta_CrossScanSnippetIdentical` (white-box, `package mitigation`) as the tests that catch it. D-71 updated with CCC-1 postmortem. `go test ./...` clean. |
| 2026-07-28 | T-10 merged. D-71 added. On-demand mitigation for any confirmed capability. `ForCap(ctx, store, repoID, capID) MitigationData` is the single shared resolve+generate path for CLI, API, and future /graph surface. `GetCapabilityMetadata` used for deterministic lookup (first-writer-wins identity fields; stable across scans). `--at` dropped: `capability_metadata` has no per-SHA history, so `--at` cannot be delivered honestly. `buildContextFromCap` (parallel to `buildContext`) sets Rule="" and Reason=""; `buildMarkdown` and `buildGenericMitigation` guard `if ctx.Rule != ""` so the "Contract rule" row is suppressed in cap-path output (violation path unchanged — all real violations have non-empty Rules). `MarkdownFromData(d MitigationData) string` converts structured data to Markdown (used by CLI and API). Golden files generated from pre-refactor `GenerateMitigation` (BBB-1); `TestGenerateMitigations_ViolationGolden` pins violation-path byte identity. `TestGenerateMitigationFromCap_CrossSurface_SnippetIdentical` asserts Snippet appears verbatim in Markdown (BBB-2). New surfaces: `tass mitigate --repo <id> [--json] <cap-id>` CLI; `GET /api/v1/mitigation/{cap_id}?repo_id=<N>` server handler (JSON default, `Accept: text/markdown` for Markdown). 7 new tests. `go test ./...` clean. |
| 2026-07-28 | T-14b merged. D-62, D-63, D-64, D-65, D-66 added. Async baseline goroutine with atomic claim gate (`ClaimBaseline` UPDATE WHERE last_progress_at IS NULL), progress heartbeat (`BumpBaselineProgress`), sweep-based stale recovery (`SweepStaleBaselines`), and `FinalizeBaseline` single-transaction flip (D-65). Pending row written synchronously before dispatch; `complete` flip strictly after final batch (D-64). Migration 015 (`last_progress_at`). Six reader guards: `BuildCBOM` (BaselineStatus field, scope=baseline_in_progress), `ReconcileWithStore` (error return), `GetUnreviewed` (BaselineInProgress bucket), `GetStats`/`CountPendingScans` (scan_kind='pr' filter), compliance report (PR-only filter), coverage gaps (empty during window). `GetUnreviewed` `PendingInitialScan` query fixed: now excludes repos with ANY baseline scan row (not just verified). `SweepStaleBaselines` format bug fixed: RFC3339 'T' separator replaced with SQLite-compatible space separator (D-65). `memStore` in handler_test.go protected with `sync.RWMutex` (pre-existing race exposed by -race). `collectSourceFilesPaginated` replaces `collectSourceFiles`: maxBaselineFiles=500, progressBatchSize=10. Gap reason string updated to include selection criterion: "first by path order." Scope confirmed: "bounded + disclosed" not "full coverage" (D-62). D-66 added: sync invariants must be explicitly reconstructed when work goes async (general principle, companion to D-41/D-47). T-14c deferred; OQ-23 opened (path-order not priority-order selection). All structural tasks complete; T-8 is next. 18 new tests: 5 concurrency (claim gate, race, sweep live/stale, finalize), 6 during-window readers (CBOM pending/in_progress/complete, reconcile guard×2 states, unreviewed bucket, stats, count, coverage-gaps, compliance). `go test -race ./...` clean. |
| 2026-07-29 | T-3 merged. Transitive/indirect dep coverage (closes AP-4). D-72 (honest-per-ecosystem coverage), D-73 (`GapTransitiveUnanalyzed` keyed on ecosystem token, not file path), D-74 (three lockfile-transition states: introduced→baselined_unreviewed, deleted→evidence-lapsed, normal→set-diff), D-75 (`IsBaselineSource` predicate; grep found 5 `source='init'` sites not 2; `CRSSeedingNeeded` kept `='init'` as a firstrun-event site), D-76 (new external-format parsers pre-validate before `ScanRemote`, disclose gap on failure — D-19 applied), D-77 (unmeasured ≠ absent general principle, grouped with D-41/D-47/D-66). Migration 016 (`evidence_lapsed_at`). `poetry.lock` + `package-lock.json` parsers. `baselineSourcesSQL` predicate constant. HHH-1 fix: `CRSSeedingNeeded` reverted from predicate to `='init'`. HHH-2 fix: lockfile pre-validation block in pipeline.go and firstrun.go. Only T-12 (naming) remains. |
| 2026-09-04 | D-79 added. Clarification of gating invariant: exactly two gates (contract violation unconditional, novel_capability opt-in). Prompted by an invariants.md bullet ("never gated") that read the default-case D-6 sentence as the whole rule. Verified against `internal/github/pipeline.go:640-671` (`determineConclusion` priority order) and `cmd/tass/schemas/contract.schema.json:89-92` (block_on enum = `["novel_capability"]`; `contract_violation` absent per D-27). No code change. |
| 2026-09-04 | D-80…D-85 added (retroactive, WO-01 documentation pass). D-80: BP-1 same-file dedup (merge-into-Locations vs #N suffix; why suffix invalidates manifests). D-81: BP-2 enclosing function (parent-node walk vs cursor scope tracking). D-82: BP-3 cross-file Locations (byID map in scanner.go). D-83: BP-4 LooksLikeEndpoint numeric-prefix gate removed (full label scan). D-84: BP-5 matchGlob DP wildcard crosses `:`. D-85: Locations initialization bug — first-occurrence branch omitted Locations seed; fix is one line (`internal/scanner/ast.go:184`); three existing tests updated; new test `TestASTScanner_SameFileTwoCallsBothLinesInLocations` added. `go test ./internal/scanner/` clean. |
| 2026-07-30 | Decision log consolidated. delta-7 merged and deleted (D-72–D-77 and changelog row already in canonical). T-12 marked merged. D-78 added: Tier 1 governance UI three-kind visual hierarchy (SEVERITY ⚠/CONTRADICTION ⊘/STATUS ⟳), icon+label enforced for colorblind safety, `unreviewed_merged`+`unanalyzed_reach`+`reverted_present`+baseline-guard rendered worst-first across dashboard stat cards, repo table Governance column, and `/graph` findings section; D-64 phantom-clean guard (pending/in_progress/none+TotalScans==0 suppress numeric zero); three batch storage methods (GetBaselineStatusByInstallation, GetUnreviewedMergedCountByInstallation, GetUnanalyzedReachCountByInstallation). §4 footer updated; Tier 2 UI noted as follow-up. OQ-15 gap explained (promoted to T-14 per 2026-07-24 changelog). OQ-3 flagged stale: reads "deferred out of T-3" but T-3 (D-72–D-76) closed lockfile parsing — consider closing. |
