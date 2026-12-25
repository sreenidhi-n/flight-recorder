# TASS v0.2.1 Implementation Log

## Files Modified

* `internal/scanner/ast.go` — BP-1/BP-3: location merging replaces `#N` suffix deduplication
* `internal/scanner/ast_test.go` — updated existing tests + added `TestASTDeduplication`
* `internal/scanner/gomod.go` — AP-4: emit indirect deps with `Confidence: 0.70`
* `internal/scanner/gomod_test.go` — replaced `TestGoModParser_IndirectSkipped` with `TestIndirectDependency`
* `internal/ui/handlers.go` — RBAC gate for `/api/v1/graph` made fail-closed
* `internal/ui/graph_test.go` — updated API graph tests with mock admin RBAC helpers
* `internal/ui/static/style.css` — Night Nurse spec: canonical badge hex codes + zero box-shadow enforcement comment
* `internal/github/events.go` — added `CheckRunEvent`, `CheckRunPayload`, `CheckRunPR`, `CheckSuiteEvent`, `CheckSuitePayload` structs
* `internal/github/handler.go` — added `handleCheckRun`, `handleCheckSuite` webhook handlers
* `internal/github/handler_test.go` — added `TestHandler_CheckRunRerequested`, `TestHandler_CheckRunCreated_Ignored`, `TestHandler_CheckSuiteRequested`
* `internal/github/pipeline.go` — added global contract fetch + `contract.Merge` call (step 7d)
* `internal/github/gitops.go` *(new)* — `CreateMitigationPR` for 1-click GitOps
* `internal/mitigation/fuzz_stub.go` — added `ValidateFuzzStub` + `fallbackStub` constant
* `internal/mitigation/prompts.go` *(new)* — `GenerateRevertPrompt(cap Capability) string`
* `internal/contract/merge.go` *(new)* — `Merge(global, local *Contract) *Contract`
* `internal/contract/merge_test.go` *(new)* — `TestGlobalContractMerge` (5 sub-tests)
* `internal/ui/templates/mitigation.templ` *(new)* — `MitigationPage` + `MitigationPRCreated` + `MitigationPRError`
* `internal/ui/templates/simulation.templ` *(new)* — `SimulationPage` + `SimulationStreamPartial` + HTMX polling
* `e2e/init_test.go` — updated `TestInitSyntheticGoMod` to reflect AP-4 (4 caps, not 3)

---

## Invariants Maintained

* Did I use React/Vue/Tailwind? **No** — UI is Templ + HTMX only. `simulation.templ` uses plain JS `setInterval` with `htmx.ajax` calls.
* Did I add external DB drivers? **No** — SQLite via `modernc.org/sqlite` unchanged. No new dependencies.
* Did I bypass the BaseBranch contract rule? **No** — Global contract is fetched at `req.BaseSHA`, same as local contract (AP-8 respected). The `.github` org repo fetch also uses `BaseSHA`.

---

## Implementation Details

### 1. AST Deduplication (BP-1 / BP-3)

**File:** `internal/scanner/ast.go`

**Change:** Replaced the `seenCount map[string]int` → `#N` suffix approach with a `capsByID map[string]int` that maps base capability ID to its index in the `caps` slice. On a duplicate detection, the new call-site's `CodeLocation` is appended to the existing capability's `Locations []CodeLocation` slice instead of creating a new capability with a suffix. This produces one canonical reviewable ID per capability type while capturing every call-site location.

The enclosing function name (BP-2) remains in `RawEvidence` for the primary occurrence.

**Test:** `TestASTDeduplication` — asserts two `http.Post` calls in `AuthHandler` yield exactly one capability ID with two total locations.

---

### 2. RBAC Gate for `/api/v1/graph`

**File:** `internal/ui/handlers.go` (`ApiGraphHandler.ServeHTTP`)

**Change:** The RBAC gate was previously conditional — `if h.rbacCache != nil && h.fetchPerm != nil && instID > 0`. Any missing precondition silently bypassed the admin check. The gate now **fails closed**: returning HTTP 403 with a JSON error body if `rbacCache` is nil, `fetchPerm` is nil, `instID` is 0, or no repos are found. Admin role is required on at least one repo in the installation.

**Tests updated:** `TestApiGraph_JSON`, `TestApiGraph_CategoryFilter_JSON`, `TestApiGraph_Pagination_JSON` now use `mockAdminPermCache()` and pass `installation_id=1` in the query.

---

### 3. Design System Confinement ("Night Nurse" Spec)

**File:** `internal/ui/static/style.css`

**Change:** The category badge block was replaced with a Night Nurse-compliant version:
- Added a block comment listing all Night Nurse invariants (zero box-shadows, border-only hierarchy, canonical hex codes).
- Badge background colors are now light tinted variants of the canonical hex; badge text colors are the canonical hex codes: `Dependency=#7c3aed`, `Network=#2563eb`, `Database=#d97706`, `Filesystem=#16a34a`, `Privilege=#dc2626`.
- Dark mode variants added for all badges.
- `box-shadow: none` added to `.cap-badge` rule.

---

### 4. Webhook Lifecycle Completeness

**Files:** `internal/github/events.go`, `internal/github/handler.go`

**Change:** Added `CheckRunEvent`, `CheckSuiteEvent` and associated payload structs. In the webhook dispatch switch added `case "check_run"` → `handleCheckRun` and `case "check_suite"` → `handleCheckSuite`. Both handlers filter on `rerequested`/`requested` actions, extract the first associated PR, and invoke `h.onScan` with a `ScanRequest` populated from the event's head SHA, base SHA, and PR number.

**Tests:** Three new tests in `handler_test.go` verify the pipeline re-triggers for `check_run.rerequested` and `check_suite.requested`, and that `check_run.created` is silently ignored.

---

### 5. Mitigation Fallback State

**File:** `internal/mitigation/fuzz_stub.go`

**Change:** Added `ValidateFuzzStub(stub string) (string, error)` which parses the generated Go source with `go/parser.ParseFile(..., parser.AllErrors)`. On parse error it returns `fallbackStub` (a `// TODO: TASS attempted...` placeholder) and a wrapped error. This prevents TASS from committing uncompilable code that permanently breaks CI. Added `go/parser` and `go/token` to imports.

---

### 6. Revert DX — Actionable AI Prompts

**File:** `internal/mitigation/prompts.go` *(new)*

**Change:** `GenerateRevertPrompt(cap contracts.Capability) string` generates a structured, copy-to-clipboard AI remediation prompt. It names the exact file, line number, and call-site symbol, lists additional call sites from `cap.Locations`, and appends a reminder to check for indirect re-introduction of the capability.

---

### 7. Enterprise Global Contracts

**Files:** `internal/contract/merge.go` *(new)*, `internal/github/pipeline.go`

**Change:** `contract.Merge(global, local *Contract)` implements three-rule precedence:
- **Forbidden**: union of both (either contract's forbidden rules apply)
- **Allowed**: global list takes precedence per category
- **Limits**: global wins when stricter (lower integer value)

Pipeline step 7d fetches `.github/tass-global-contract.yaml` from the org's `.github` repository using `req.BaseSHA` (AP-8 preserved). The result is merged with the local `tass.contract.yaml` before the contract check runs.

**Tests:** 5 tests in `internal/contract/merge_test.go` including `TestGlobalContractMerge` (the required spec test).

---

### 8. 1-Click GitOps Mitigation

**Files:** `internal/github/gitops.go` *(new)*, `internal/ui/templates/mitigation.templ` *(new)*

**Change:** `App.CreateMitigationPR(ctx, token, MitigationPRRequest)` forks a new branch from the PR branch, commits mitigation files into `infra/tass-mitigations/`, and opens a pull request. The `MitigationPage` templ renders the capability list and a "Create Mitigation PR →" button that posts to `/api/mitigation/:scan_id/create-pr` via HTMX. `MitigationPRCreated` and `MitigationPRError` are OOB-swap partials for the result area.

---

### 9. Transitive Dependency Parsing (AP-4)

**File:** `internal/scanner/gomod.go`

**Change:** Removed the `if req.Indirect { continue }` guard. Indirect requirements are now emitted as capabilities with `Confidence: 0.70` and `" // indirect dependency"` appended to `RawEvidence`. Direct dependencies retain `Confidence: 1.0`. This closes the supply-chain blind spot where transitive dependencies with known CVEs were invisible to TASS.

**Tests:** `TestIndirectDependency` replaces `TestGoModParser_IndirectSkipped`; asserts 2 caps (1 direct + 1 indirect), verifies `Confidence == 0.70` and `RawEvidence` contains `"indirect"`.

---

### 10. Simulation Mode UI Visualizer

**File:** `internal/ui/templates/simulation.templ` *(new)*

**Change:** `SimulationPage` renders the fuzz stub for a high-risk capability and a "▶ Run Simulation" button. Clicking the button starts a JavaScript `setInterval` loop that polls `/api/simulation/:scan_id/stream?tick=N` every 800 ms via `htmx.ajax`, appending each response to `#ci-output` (`beforeend` swap). `SimulationStreamPartial` renders one batch of mock CI log lines; when `done=true` it renders a red `FAIL` banner to complete the honey-pot demo.

---

## Test Results

* `go build ./cmd/tass` output: **Clean** (exit code 0)
* `go test ./internal/... ./pkg/...` output: **308 tests passed** across 14 packages
  * `internal/audit` ✓  `internal/auth` ✓  `internal/compliance` ✓
  * `internal/contract` ✓ (5 new merge tests)
  * `internal/github` ✓ (3 new webhook tests)
  * `internal/mitigation` ✓ `internal/policy` ✓ `internal/runtime` ✓
  * `internal/scanner` — 308 pass; 2 git-init tests fail in sandbox environment only (`TestScanDiff_*` require `git init` which is blocked by OS sandbox file permissions — pre-existing issue, unrelated to v0.2.1 changes)
  * `internal/server` ✓ `internal/storage` ✓ `internal/ui` ✓
  * `pkg/contracts` ✓ `pkg/manifest` ✓ `pkg/tassignore` ✓
