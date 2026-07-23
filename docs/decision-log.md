# TASS — Decision Log

**Status:** Living document · **Last updated:** 2026-07-23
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

### D-21 · `ErrObjectNotFound` lives in `pkg/errs` · 2026-07-23 · T-1b

New one-file package. Both `internal/scanner` and `internal/github` import it. Message is `"object not found at ref"` — deliberately not git-specific, since it now also serves Contents API 404s.

**Why:** §1.2 defines `pkg/*` as shared types with no internal imports, which is exactly what a sentinel needed by two independent fetch mechanisms is. Defining it in `internal/scanner` would imply the AST package owns not-found semantics for HTTP fetches. `internal/github → internal/scanner` is permitted by §1.2, so this is a semantic choice rather than a dependency-graph necessity.

---

## 4. Task status

| ID | Task | Status |
|---|---|---|
| T-0 | `architecture.md` → v0.3 | ✅ merged · ⚠ see §5 OQ-1 |
| T-1 | AP-3 sentinel error in `gitShowFile` | ✅ merged |
| T-1b | Sentinel parity in Contents API fetch path | ✅ merged · ⚠ see OQ-7 |
| T-2 | AP-1 base-branch AST comparison | ▶ in progress |
| T-3 | AP-4 indirect dependencies | ⬜ |
| T-4 | Novel capabilities stop blocking | ⬜ |
| T-5 | Delete Dynamic Red-Team check | ⬜ |
| T-6 | Delete AI-signature detection | ⬜ |
| T-7 | CBOM becomes export, not commit | ⬜ · blocked-by OQ-7 |
| T-8 | LLM egress classification → contract | ⬜ |
| T-9 | Layer 2 promotion + AP-2 / AP-5 | ⬜ |
| T-10 | Mitigation on demand | ⬜ |
| T-11 | `tass ingest claude-security` | ⬜ |
| T-12 | Naming cleanup | ⬜ |

**T-0 → T-4 is the minimum viable repositioning.** Everything after is upside.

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

**OQ-5 · Renamed files break the base-branch comparison.** ⚠ *T-2 must handle this explicitly*

GitHub's Files API returns `filename` as the **new** name for a renamed file and the old name in `previous_filename`. Head fetches therefore succeed. Base fetches of `filename` at `baseSHA` **404**, because at base the file had a different name.

Consequence for T-2: the base capability set comes back empty for every renamed file, so **every capability in every renamed file surfaces as novel** — AP-1 reproduced for renames, one task after AP-1 is fixed.

Fix: when a file's PR status is `renamed`, fetch `previous_filename` at `baseSHA`. `FetchDepFiles` currently filters `removed` but not `renamed`.

**OQ-6 · No ref validation exists for the HTTP fetch path.** ⚠ *T-2 must name this*

The Contents API returns 404 for both "this file doesn't exist at this SHA" and "this SHA doesn't exist," so D-13's elimination argument has no HTTP analogue. The base SHA arrives raw from the webhook body. If a force-push invalidates it between webhook fire and pipeline execution, every base fetch returns `ErrObjectNotFound` and the pipeline reads every file as new in the PR (D-19, case 3).

Proposed fix, deferred to T-2: validate the base SHA against the PR's merge base via a lightweight compare API call before fetching any base files. HTTP-native equivalent of `validateRef`.

**OQ-7 · `CoverageGaps` is in-memory only.** ⚠ *must land before T-7*

T-1b populates `ScanResult.CoverageGaps` per scan and renders it in the PR comment and check summary, but does not persist it. Consequence: the dashboard, `/api/v1/graph`, and the CBOM export all present scans as complete when they were not.

D-20 requires disclosure in output; an ephemeral disclosure satisfies the letter and not the intent. The CBOM is the audit artifact (D-4), so a gapless CBOM generated from gap-carrying scans is an artifact that misrepresents its own coverage.

Fix: persist `CoverageGap` rows alongside `scan_results`, expose on `/api/v1/graph`, include in the CBOM export. **Blocking for T-7**, not for T-1b.

**OQ-8 · Repo-wide `nil, nil`-on-error sweep.** Per D-19, the pattern has appeared three times in two tasks. T-1 and T-1b fixed the instances they touched. Nobody has grepped the whole repo for `return nil, nil` (and multi-value equivalents) on error branches. Worth doing once, as its own small task, rather than discovering the fourth instance in production.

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

---

## 8. Changelog

| Date | Change |
|---|---|
| 2026-07-23 | Document created. D-1 … D-18, OQ-1 … OQ-4, X-1, X-2. T-0 and T-1 merged. |
| 2026-07-23 | T-1b plan review. Added D-19 (failure never defaults to absent), D-20 (coverage gaps disclosed), D-21 (`pkg/errs`), OQ-5 (renames break base comparison), OQ-6 (no HTTP ref validation). |
| 2026-07-23 | T-1b merged. Added OQ-7 (CoverageGaps not persisted, blocks T-7), OQ-8 (repo-wide `nil, nil` sweep). T-2 started. |
| 2026-07-23 | T-2 pre-work: OQ-1 closed — C-1 through C-4 fixed in architecture.md. Added D-22 (base subtraction in scanner before manifest.Diff), D-23 (ScanDiff rename handling via --name-status -M), D-24 (CoverageGap.Kind: not_scanned vs not_compared), D-25 (operational failure threshold on not_scanned gaps only), D-26 (rules hash on ASTScanner for cache key stability). |
