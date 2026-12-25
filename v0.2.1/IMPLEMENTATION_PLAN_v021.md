# TASS v0.2.1 — Implementation Plan

_Generated: Thu Jun 25, 2026_

## Overview

v0.2.1 is an architecture patch and feature expansion release. It closes 5 architectural guardrail gaps (Phase 1) and adds 5 go-to-market features (Phase 2). All changes are additive or narrowly targeted bug-fixes — no breaking API changes.

---

## Phase 1 — Architectural Guardrails (Patching Existing Flaws)

### 1.1 AST Identity & Deduplication

| Field | Detail |
|---|---|
| **Target** | `internal/scanner/ast.go` |
| **Bug** | Nested control blocks collapse into identical IDs; secondary occurrences silently dropped |
| **Fix** | Replace `seenCount → #N suffix` with `capsByID → Locations merge`. Same capability type → one ID, many locations |
| **Invariant** | Capability IDs remain deterministic; `RawEvidence` retains enclosing function name (BP-2) |
| **Test** | `TestASTDeduplication` — two `http.Post` in `AuthHandler` → 1 ID, 2 locations |

### 1.2 Cross-Repository RBAC Gate

| Field | Detail |
|---|---|
| **Target** | `internal/ui/handlers.go` (`ApiGraphHandler`) |
| **Bug** | `/api/v1/graph` RBAC check gated on `rbacCache != nil` — nil cache = silent bypass |
| **Fix** | Fail-closed: return HTTP 403 if rbacCache is nil, fetchPerm is nil, instID is 0, or no repos found |
| **Invariant** | Admin role required on at least one repo in installation |

### 1.3 Design System Confinement ("Night Nurse")

| Field | Detail |
|---|---|
| **Target** | `internal/ui/static/style.css` |
| **Bug** | Ambiguous "hand-written CSS" rule allows drift; badge colors inconsistent |
| **Fix** | Canonical hex codes in badge rules; `box-shadow: none` enforced; enforcement comment block added |
| **Palette** | `#7c3aed` dep · `#2563eb` net · `#d97706` db · `#16a34a` fs · `#dc2626` priv |

### 1.4 Webhook Lifecycle Completeness

| Field | Detail |
|---|---|
| **Target** | `internal/github/events.go`, `internal/github/handler.go` |
| **Bug** | `check_run.rerequested` and `check_suite.requested` events ignored — re-runs show spinner forever |
| **Fix** | New handlers route both events to `h.onScan` via `ScanRequest` |
| **Tests** | 3 new tests: rerequested triggers pipeline; created is ignored; suite.requested triggers pipeline |

### 1.5 Mitigation Fallback State

| Field | Detail |
|---|---|
| **Target** | `internal/mitigation/fuzz_stub.go` |
| **Bug** | Generated fuzz stub committed to PR without syntax validation — can break CI permanently |
| **Fix** | `ValidateFuzzStub(stub) (string, error)` uses `go/parser` to validate; returns `fallbackStub` on error |
| **Contract** | Callers MUST use `ValidateFuzzStub` output — never commit raw `GenerateFuzzStub` output |

---

## Phase 2 — Feature Expansion (Go-To-Market Value)

### 2.6 Revert DX — Actionable AI Prompts

| Field | Detail |
|---|---|
| **Target** | `internal/mitigation/prompts.go` (new) |
| **Feature** | Copy-to-clipboard remediation prompt when user clicks "Revert" |
| **API** | `GenerateRevertPrompt(cap contracts.Capability) string` |
| **Output format** | `"TASS blocked this PR due to an unauthorized LLM Execution. Rewrite <file> at line <N> to remove the direct call to <symbol>..."` |

### 2.7 Enterprise Global Contracts

| Field | Detail |
|---|---|
| **Target** | `internal/contract/merge.go` (new), `internal/github/pipeline.go` |
| **Feature** | Org-level `tass-global-contract.yaml` enforcement. Global rules take precedence |
| **Merge rules** | Forbidden = union; Allowed = global list per category; Limits = stricter of global/local |
| **Fetch path** | `owner/.github` repo → `.github/tass-global-contract.yaml` at `BaseSHA` |
| **Tests** | `TestGlobalContractMerge` + 4 edge case tests |

### 2.8 1-Click GitOps Mitigation

| Field | Detail |
|---|---|
| **Target** | `internal/github/gitops.go` (new), `internal/ui/templates/mitigation.templ` (new) |
| **Feature** | "Create Mitigation PR" button branches, commits IaC files, opens PR |
| **Flow** | Resolve HEAD SHA → `CreateBranch` → PUT files to `infra/tass-mitigations/` → open PR |
| **UI** | HTMX POST to `/api/mitigation/:scan_id/create-pr` → inline result partial |

### 2.9 Transitive Dependency Parsing (AP-4)

| Field | Detail |
|---|---|
| **Target** | `internal/scanner/gomod.go` |
| **Feature** | Close supply-chain blind spot: `// indirect` deps now scanned |
| **Tags** | `Confidence: 0.70`, `RawEvidence` contains `"// indirect dependency"` |
| **Impact** | `e2e/init_test.go` updated: 4 caps now expected (was 3) |

### 2.10 Simulation Mode UI Visualizer

| Field | Detail |
|---|---|
| **Target** | `internal/ui/templates/simulation.templ` (new) |
| **Feature** | Honey-pot demo: streams simulated CI output showing fuzzer breaking the build |
| **Polling** | `setInterval` + `htmx.ajax` at 800 ms intervals; 12 ticks max |
| **Endpoint** | `GET /api/simulation/:scan_id/stream?tick=N` → `SimulationStreamPartial` |

---

## Phase 3 — Test & Verification

### Required Tests — Status

| Test | File | Status |
|---|---|---|
| `TestASTDeduplication` | `internal/scanner/ast_test.go` | ✅ PASS |
| `TestIndirectDependency` | `internal/scanner/gomod_test.go` | ✅ PASS |
| `TestGlobalContractMerge` | `internal/contract/merge_test.go` | ✅ PASS |
| `TestHandler_CheckRunRerequested` | `internal/github/handler_test.go` | ✅ PASS |
| `TestHandler_CheckSuiteRequested` | `internal/github/handler_test.go` | ✅ PASS |

### Build Verification

```
go build ./cmd/tass   → exit 0 (clean)
go test ./...         → 308 PASS (2 pre-existing sandbox failures in scanner git tests)
```

---

## Anti-Patterns Guarded Against

| AP | Description | Status |
|---|---|---|
| AP-1 | Layer 1 whole-file re-scan | Not introduced |
| AP-2 | Unbounded goroutines | Not introduced |
| AP-3 | gitShowFile error conflation | Not introduced |
| AP-4 | Invisible indirects | **FIXED** in gomod.go |
| AP-5 | Runtime extraction gaps | Not modified |
| AP-6 | Parser mutex bottleneck | Not modified |
| AP-7 | Redundant Docker COPY | Not modified |
| AP-8 | Contract bypass | Maintained — global contract fetched at `BaseSHA` |

---

## Files Added (New)

```
internal/contract/merge.go
internal/contract/merge_test.go
internal/github/gitops.go
internal/mitigation/prompts.go
internal/ui/templates/mitigation.templ
internal/ui/templates/simulation.templ
v0.2.1/AGENT_CHANGELOG_v021.md
v0.2.1/IMPLEMENTATION_PLAN_v021.md
```
