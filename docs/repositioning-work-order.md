# TASS — Repositioning Work Order

**Target:** Claude Code, one task per session/PR
**Spec ref:** `architecture.md` v0.2 → v0.3
**Rule:** Do not batch these. Each task is a separate PR with its own tests.

---

## Read this first

The product is changing category, not just fixing bugs.

**Old framing:** a scanner that catches capabilities AI-generated code introduces and blocks the PR until a human reviews each one.

**New framing:** a deterministic control plane for what software is allowed to reach. Three legs — **declare** (`tass.contract.yaml`), **enforce** (deterministic dep + AST diff, blocks only on contract violation), **verify** (reconcile declared capability against observed runtime egress).

Consequences that drive most of the tasks below:

- **Determinism is the product.** Anything that makes output vary between runs on identical input is a defect, not a tradeoff.
- **Only policy violations block merges.** Novel-but-permitted capabilities are recorded, not gated.
- **TASS never writes to a customer repository.** The manifest is an export, not a commit.
- **Discovery is out of scope.** Vulnerability hunting and fuzz enforcement belong to other tools. TASS governs reach.

---

## T-0 — Update `architecture.md` to v0.3 (DO THIS FIRST)

`architecture.md` is the enforced boundary spec. Every task below contradicts some part of it. Update the spec before touching code or the implementation tasks will conflict with their own reference document.

Changes:

1. **§1.1 Hard Invariants** — add two rows:

   | # | Constraint | Rationale |
   |---|---|---|
   | I-7 | No Check Run may conclude `action_required` or `failure` except on a `tass.contract.yaml` violation | Novel-but-permitted capabilities are recorded, not gated. Merge blocking is reserved for policy the customer authored. |
   | I-8 | TASS requires `contents: read` on the GitHub App. It never writes to a customer repository. | The manifest is a generated export derived from authoritative SQLite state, not a committed artifact. Removes merge-conflict surface and the third-party-write vendor objection. |

2. **§2** heading currently reads "The AST Capability Engine (Layers 0, 1, and 2)" but only defines Layers 0 and 1. Add **§2.7 — Layer 2: Runtime Reconciliation**, specifying `internal/runtime/` as a first-class layer (see T-8), not an implementation detail referenced only in Appendix A.

3. **§3** — delete §3.2 (The Red-Teaming Loop) entirely. Retain §3.1 (mitigation templates) and rewrite the §3 heading as "Mitigation Generation." Move `GenerateFuzzStub` under §3.1 as an on-demand artifact, not a gate.

4. **§4.1** — remove pipeline steps 4, 14, 15, 18 (see T-4, T-5).

5. **§4.2** — rewrite the Hard Block Mechanism table. One check run. `failure` only on contract violation.

6. **§4.4** — remove step 2 (commit manifest to PR branch).

7. Global find/replace: retire the expansion **"Trusted AI Security Scanner."** TASS stands alone as a wordmark. Where a category name is needed, use **capability governance**; where an artifact name is needed, use **Capability Bill of Materials (CBOM)**.

---

# P0 — Correctness

These are prerequisites for showing the product to anyone. Nothing else matters until they land.

## T-1 — Fix AP-3: sentinel error in `gitShowFile`

**File:** `internal/scanner/scanner.go`

`gitShowFile` currently returns `nil, nil` on all failure paths, so "this file does not exist at this ref" is indistinguishable from "the API call failed."

- Define `var ErrObjectNotFound = errors.New("git object not found")`.
- Return `ErrObjectNotFound` only for genuine 404 / object-missing responses.
- Propagate every other error to the caller unchanged.
- Update all call sites to distinguish the two.

**Why this is first:** T-2 depends on it. Without the distinction, a transient fetch failure on the base branch silently produces an empty base capability set, which turns every capability in that file into a false novel finding. That failure mode is worse than the bug being fixed.

**Test:** table test covering 404 → `ErrObjectNotFound`, 500 → propagated error, 200 → content. Assert no path returns `nil, nil`.

---

## T-2 — Fix AP-1: compare against a base-branch AST scan

**Files:** `internal/scanner/scanner.go`, `internal/github/pipeline.go`

**The bug:** Layer 1 AST-scans the *entire* HEAD file, and `manifest.Diff` filters only against the committed manifest. Any pre-existing, unmanifested capability in a touched file surfaces as novel. On a real repository, one developer touching one legacy file floods the reviewer.

**The fix:**

- Pipeline step 7 currently fetches changed source files at HEAD only. Also fetch the same paths at `BaseSHA`.
- AST-scan both. Compute:
  ```
  novel = caps(HEAD) − caps(BASE) − caps(manifest)
  ```
- A file that does not exist at `BaseSHA` (`ErrObjectNotFound` from T-1) yields an empty base set — correct behaviour for a newly added file.
- Any *other* error fetching the base version must abort the scan and set the check run to `failure` with an operational message. Never silently degrade to an empty base set.

**Keep intact:** `manifest.Diff` stays a pure set difference on `Capability.ID` (§2.5). Do not add fuzzy matching, location comparison, or evidence comparison. The base-scan subtraction happens *before* `Diff` is called, not inside it.

**Test — this is the acceptance test for the whole task:**
Fixture repo with an unmanifested `open()` call in `core/logging.py`. A PR that adds one unrelated line to that file must produce **zero** novel capabilities. Add a second case: a PR that adds a *new* `subprocess.run` to the same file produces exactly one.

---

## T-3 — Fix AP-4: indirect dependencies

**File:** `internal/scanner/gomod.go`

`// indirect` requires are silently skipped, so transitive dependencies with privileged capabilities are invisible. For a product whose claim is complete accounting of reach, a known blind spot in transitive deps is disqualifying.

- Parse indirect requires.
- Emit with `Confidence: 0.70` and `Note: "indirect dependency"`.

**Scope boundary — do not exceed:** `requirements.txt` and `package.json` do not list transitive dependencies at all. Proper coverage needs lockfile parsing (`poetry.lock`, `package-lock.json`, `requirements.lock`). **Do not implement that in this task.** Open a follow-up issue and note the gap in the coverage section of the scan output so it is disclosed rather than hidden.

---

# P1 — The repositioning

## T-4 — Novel capabilities no longer block merges

**Files:** `internal/github/checks.go`, `internal/github/pipeline.go`

Current behaviour (§4.2): novel capabilities → `action_required` → PR blocked until every card is decided.

**New behaviour for the single "TASS Capability Review" check:**

| Scenario | Conclusion |
|---|---|
| No novel capabilities | `success` |
| Novel capabilities, no contract violation | `success`, with count in the check title and the table in the summary |
| Contract violation | `failure` |
| Operational error (see T-2) | `failure`, with an explicitly operational message |

Add an opt-in escape hatch to the contract schema for organisations that genuinely want the strict gate:

```yaml
enforcement:
  block_on:
    - contract_violation      # always active, not removable
    - novel_capability        # opt-in, default OFF
```

Default is contract violations only.

**Rationale to preserve in the code comment:** the contract is the customer's own policy. A gate the customer authored does not generate resentment; a gate the vendor imposed does. This change is what makes the contract file load-bearing.

---

## T-5 — Delete the Dynamic Red-Team check

**Delete:**
- `internal/github/fuzz_check.go` (`CheckFuzzPresence`)
- Pipeline steps 4, 14, 18 (create / run / conclude the second check run)
- `RequiresFuzzing` field on the capability struct and all references
- `RenderComment` section 3 (`🧪 TASS — N capabilities require fuzz tests`)

**Keep and rewire:** `internal/mitigation/fuzz_stub.go` / `GenerateFuzzStub`.
- Expose as `tass fuzz-stub <capability-id>` (CLI)
- Expose in the UI mitigation panel as a downloadable artifact
- Expose at `GET /api/v1/fuzz-stub/{capability_id}`

**Rationale:** the gate byte-scanned an adjacent `_test.go` for the substring `func Fuzz`. `func FuzzNothing(f *testing.F) {}` satisfies it. It hard-blocked merges on a check that measured whether six characters were typed. It was also Go-only (`_test.go`, `testing.F`) despite a scanner supporting Python and JavaScript, so it fired inconsistently across polyglot repositories. The generator is a gift; the gate was a tax. Same code, opposite relationship with the user.

**Test:** PR introducing a `CatLLMExecution` capability with no adjacent test file produces exactly one check run, concluding `success`, with a fuzz stub available from the UI.

---

## T-6 — Delete AI-signature detection

**Delete:**
- Pipeline step 15 (commit-message heuristics)
- `RenderComment` section 1 (`🤖 AI-Generated Code Detected` blockquote)
- The heuristic itself and its tests

**Rationale:** the signals were a `Co-authored-by` trailer (opt-in, removable, trivially spoofed) and "many lines across new files with no history" (describes every scaffold, migration, vendored file, and generated client). It was the first section of the most-read output and the least defensible claim in the product. The capability-diff mechanism does not depend on it.

---

## T-7 — Manifest becomes an export, not a commit

**File:** `internal/github/verifier.go`

Remove step 2 of the commit-and-update cycle (commit `tass.manifest.yaml` to the PR branch via the Contents API). Keep steps 1, 3, and 4 — generate, snapshot to `manifest_history`, update the check run.

**Reduce the GitHub App permission from `contents: write` to `contents: read`.** Verify nothing else in `internal/github/` requires write.

**Add export paths:**
- `tass export-manifest --repo <full_name> [--at <sha>] [-o path]` — CLI
- `GET /api/v1/manifest?repo=<full_name>&at=<sha>` — same projection as JSON or YAML by `Accept` header

Both read from `manifest_history` / SQLite, which is already authoritative.

**Unaffected:** `tass init` still writes `tass.manifest.yaml` locally for the bootstrap flow. That is a local CLI write by the user, not a server write to a repository.

**Rationale:** this deletion resolves two independent problems at once. It removes the merge-conflict surface (every concurrent PR appending to one YAML file with automated commits), and it removes the worst vendor-security-review question — a third-party service holding write access to source code while selling supply-chain hygiene.

---

## T-8 — Move LLM egress classification from rule to contract

**Files:** `rules/{go,python,js}/llm_http_client.scm`, `.meta.yaml` sidecars, `internal/scanner/ast.go`, contract schema

**The problem:** §2.4 hardcodes LLM provider hostnames inside the `#match?` predicate of the Tree-sitter query, and matches only direct string literals. In an enterprise, feature code does not call `api.openai.com` — it calls an internal gateway. The highest-value detection category fails precisely where the buyer lives.

**The fix — do not template the `.scm`.** Tree-sitter predicates compile at query-load time; generating queries from config makes rule loading nondeterministic and much harder to test. Instead:

1. **Broaden the query** to capture *all* string-literal URLs at outbound HTTP call sites. The `.scm` becomes stable and simple.
2. **Classify in Go, after matching.** Compare the captured `@url` against:
   - built-in defaults (the current provider list, now a Go constant)
   - `llm_egress:` from `tass.contract.yaml`
3. **Add wrapper-module detection.** Add `internal_llm_wrappers:` to the contract so an organisation can declare `["platform.llm", "internal.ai.client"]` and have calls through their own abstraction layer classified as `CatLLMExecution`.

New contract schema fields:

```yaml
llm_egress:
  - llm-gateway.internal.corp
internal_llm_wrappers:
  - platform.llm
  - internal.ai.client
```

Update `schemas/contract.schema.json` and bump `capability-manifest-spec`. Note in the changelog that classification config is now spec-level, not rule-level.

**Preserve:** categories are assigned at detection time and never mutated downstream (§2.3). Classification happens *inside* `ScanDiff`, before the capability is returned. Nothing after `ScanDiff` may change `Category`.

---

# P2 — Elevate the moat

## T-9 — Promote Layer 2 to a first-class layer

`internal/runtime/` currently exists only as two entries in the anti-pattern appendix. It is the strongest differentiator in the codebase and it is undocumented.

**Fix AP-2** (`internal/runtime/diff.go`): one goroutine per unique `dstIP:dstPort` during DNS resolution causes a goroutine storm on large VPC flow logs. Replace with a bounded worker pool via `errgroup.SetLimit`.

**Fix AP-5** (`internal/runtime/manifest.go`): `ExtractNetworkEndpoints` reads only `entry.Name` and `entry.Note`, so URLs captured in `Locations` or `RawEvidence` are invisible to runtime matching. Take the explicit option from the anti-pattern note — **add an `endpoints: []string` field to `ManifestEntry`**, populated at detection time from the `@url` capture in T-8. Do not scrape `Locations`-adjacent evidence; that reintroduces fuzzy matching into a system whose value is determinism.

**Add reconciliation output.** The comparison produces two lists, and both are products:

- `declared_not_observed` — a capability was confirmed and permitted but never exercised in the observation window. Dead policy, over-granted permission, audit finding.
- `observed_not_declared` — traffic to an endpoint no capability declares. Governance incident.

**Surface:**
- `tass reconcile --flow-logs <path> --repo <full_name> [--window 30d]` — CLI
- Both lists on `/graph` as filterable states
- Both in the `/api/v1/graph` response envelope

---

## T-10 — Mitigation generation on demand, not only on violation

**File:** `internal/mitigation/generator.go` and call sites

Currently mitigations render only for a `contract.Violation`. Generate for any confirmed capability on request.

- Refactor `GenerateMitigation` / `GenerateMitigationData` to accept a `Capability` directly. Keep the `Violation` path as a thin wrapper so §3.1 behaviour is unchanged.
- `tass mitigate <capability-id>` — CLI
- `GET /api/v1/mitigation/{capability_id}` — API
- Surface in the `/graph` row detail view

**Preserve the invariant:** deterministic output, no network calls, no side effects. This is the property that makes the output an auditable control rather than a suggestion. Add a test asserting byte-identical output across repeated calls for the same input.

---

## T-11 — `tass ingest claude-security`

Ingest findings from the Claude Security plugin so discovery output and governance state render in one place.

**Input:** `CLAUDE-SECURITY-<timestamp>/` directory
- `CLAUDE-SECURITY-RESULTS.jsonl` — one JSON object per line: finding ID, impact, exploit scenario, severity, confidence, recommendation
- `CLAUDE-SECURITY-REVISION-<commit>.json` — the revision stamp, so findings are tied to the commit they describe

**Storage:** new table `external_findings`
```
source, finding_id, severity, confidence, file, line,
capability_id (nullable), scanned_commit, ingested_at
```

**Join:** match findings to capabilities by `file` + `line` proximity within the same scan revision. Leave `capability_id` null when no capability matches — an unjoined finding is still worth displaying, and forcing a join would be exactly the fuzzy matching this system avoids elsewhere.

**Surface:** on `/graph` rows and in the `/api/v1/graph` response.

**Do not** parse their report Markdown. `.jsonl` is the machine-readable contract; the Markdown is for humans and will change shape.

**Target row after this lands** — the reason the task exists:

> `ast:python:os:subprocess:run` · `export/pdf.py:14` · confirmed by **alex** 2026-07-22 · contract: `allowed` · runtime: **observed** · external finding **F3** (high, injection) · mitigation: `securityContext drop:["ALL"]`

What it can reach, who authorised it, whether policy permits it, whether it actually happens, what is wrong with it, and how it is constrained. Nothing else renders that row.

---

# P3 — Naming

## T-12 — Retire "Trusted AI Security Scanner"

- Manifest header comment: `# Generated by TASS (Trusted AI Security Scanner)` → `# Generated by TASS — Capability Bill of Materials`
- Check run name: `"TASS Security Scan"` → `"TASS Capability Review"`
- README, CLI help text, `tass version` banner, UI page titles
- Do **not** rename the binary, module path, config filenames (`tass.manifest.yaml`, `tass.contract.yaml`), or capability ID prefixes. Those are user-visible contracts.

---

# Suggested order

```
T-0   spec first, always
T-1 → T-2   (T-2 depends on T-1)
T-3
T-4, T-5, T-6   (independent, can interleave)
T-7
T-8
T-9, T-10, T-11
T-12
```

**T-0 through T-4 is the minimum viable repositioning.** Everything after that is upside.

---

# Guardrails for the session

Paste these alongside whichever task is in flight:

- One task per PR. Do not batch. Do not start the next task because the current one felt small.
- The hard invariants in `architecture.md` §1.1 hold, including the new I-7 and I-8.
- Determinism is a correctness property. Any change that could produce different output on identical input is a defect regardless of how much better the output is.
- Do not add dependencies. I-4 stands: no external runtime assets, no JavaScript frameworks, no charting libraries.
- Categories are assigned at detection time and never mutated downstream (§2.3).
- `manifest.Diff` stays a pure set difference on `Capability.ID`. No fuzzy matching enters this codebase.
- When a task says delete, delete. Do not comment out, do not leave behind a feature flag, do not preserve "in case we need it." Git has the history.
- If a task turns out to require a change to `architecture.md` that T-0 did not anticipate, stop and say so rather than silently diverging from the spec.
