# TASS — Architecture Specification

**Version:** 0.2 · **Spec ref:** capability-manifest-spec@0.1 · **Status:** Active

This document is the absolute boundary definition for all TASS implementation work. Every invariant stated here is enforced. Deviation is a defect.

---

## 1. System Boundary & Core Invariants

TASS is a single statically-linked Go binary (`cmd/tass`). It is deployed as pid 1 inside a Fly.io container. There are no sidecar processes, no external caches, no message queues, no background workers outside the main process. The binary operates in two modes: CLI (`tass init | scan | seed | spec | validate-manifest | version`) and HTTP server (`tass serve`).

```
┌──────────────────────────────────────────────────────────────────────┐
│  tass (single binary, pid 1 in container)                            │
│                                                                      │
│  CLI mode:   tass init | scan | seed | spec | validate-manifest     │
│  Server mode: tass serve ──► :8080                                  │
│                                                                      │
│  ┌────────────────┐  ┌────────────────┐  ┌────────────────────────┐  │
│  │  internal/     │  │  internal/     │  │  internal/             │  │
│  │  scanner/      │  │  github/       │  │  server/ + ui/         │  │
│  │  (CGO)         │  │  (HTTP)        │  │  (Templ + HTMX)        │  │
│  └──────┬─────────┘  └──────┬─────────┘  └──────────┬─────────────┘  │
│         │                   │                        │                │
│  ┌──────┴─────────┐        │                        │                │
│  │  internal/     │        │                        │                │
│  │  mitigation/   │        │                        │                │
│  │  (fuzz + IaC)  │        │                        │                │
│  └──────┬─────────┘        │                        │                │
│         └──────────────────┴────────────────────────┘                │
│                             │                                        │
│                    internal/storage/ (SQLite WAL)                    │
└──────────────────────────────────────────────────────────────────────┘
```

### 1.1 Hard Invariants

These constraints are non-negotiable. Any commit that violates one is rejected.

| # | Constraint | Rationale |
|---|---|---|
| I-1 | `CGO_ENABLED=1` at build time | `github.com/smacker/go-tree-sitter` wraps C Tree-sitter grammars via CGO. The AST engine cannot function without it. |
| I-2 | `modernc.org/sqlite` for all database access | Pure-Go SQLite driver. Prevents a second CGO linker dependency for the storage layer. No other database drivers are permitted. |
| I-3 | Single SQLite file at `/data/tass.db`, WAL mode | One writer process at a time. No concurrent writer processes. No connection pooling that spawns external processes. |
| I-4 | Zero external assets at runtime | No React, Vue, Angular, Tailwind, Pico CSS, external fonts, CDN links, or JavaScript charting libraries. The UI is Templ + HTMX + hand-written CSS. PDF output uses standard Type1 core fonts. Tree-sitter rules are embedded via `//go:embed`. |
| I-5 | All secrets via environment variables | Private key is written to disk only by `docker-entrypoint.sh` at container boot, never committed to the image or repository. |
| I-6 | No `sync.Mutex` parser serialization | Tree-sitter parsers are instantiated per worker goroutine, not shared behind a global lock (see AP-6). |

### 1.2 Package Dependency Graph

Allowed import directions. No cycles permitted.

```
cmd/tass
  → internal/{github,server,ui,scanner,auth,audit,compliance,contract,mitigation}
  → pkg/{contracts,manifest}

internal/github     → internal/{scanner,storage,audit,contract,mitigation}
                    → pkg/{contracts,manifest}
internal/server     → internal/{storage,audit,compliance,github,auth}
internal/ui         → internal/{storage,mitigation}
internal/scanner    → pkg/{contracts,manifest}
internal/mitigation → internal/contract → pkg/contracts
internal/audit      → internal/storage  (via adapter: internal/server/audit_adapter.go)
internal/compliance → internal/{audit,storage}

pkg/*               → (no internal/ imports — shared types only)
```

Circular import prevention: `internal/audit` and `internal/storage` use mirrored struct types. The bridge lives exclusively in `internal/server/audit_adapter.go`. Adding a direct import in either direction breaks this invariant.

### 1.3 Build & Embed Invariants

| Artifact | Embed mechanism | Rebuild required on change |
|---|---|---|
| Tree-sitter rules (`rules/`) | `embedrules.go` via `//go:embed rules` | Yes — `go build` |
| JSON schemas (`cmd/tass/schemas/`) | `cmd/tass/spec.go` via `//go:embed schemas` | Yes — `go build` |
| Templ templates | `templ generate` → `*_templ.go` | Yes — `make generate && go build` |

Correct build order: `make generate → go build ./cmd/tass → go test ./...`

`version`, `commit`, `buildDate` are set via `-ldflags` in the Makefile. A binary built without ldflags reports `dev / none / unknown`.

---

## 2. The AST Capability Engine (Layers 0, 1, and 2)

### 2.1 Detection Layers

The engine has two strictly ordered detection layers. Layer 0 always runs first; Layer 1 runs concurrently across files after Layer 0 completes.

```
Layer 0 — Dependency Diffing
  Input:  go.mod, requirements.txt, package.json (base branch vs HEAD)
  Output: []Capability{Category: external_dependency, Source: layer0_dependency}
  ID:     dep:{go|py|npm}:{package_path}

Layer 1 — Tree-sitter AST Queries
  Input:  Changed source files (.go, .py, .js, .mjs, .cjs) at HEAD
  Output: []Capability{Category: <from .meta.yaml>, Source: layer1_ast}
  ID:     ast:{lang}:{cap_id}:{symbol_capture_text}
  Note:   Entire file is AST-scanned, not just changed lines.
          manifest.Diff filters by ID.
```

### 2.2 Tree-sitter Integration

TASS uses `github.com/smacker/go-tree-sitter` with CGO-linked grammar shared libraries for Go, Python, and JavaScript. Each worker goroutine instantiates its own `sitter.Parser` — the parser is **not** shared behind a mutex (I-6).

Rules live in `rules/{go,python,js}/` as paired files:
- `*.scm` — a Tree-sitter S-expression query with `#match?` predicates for precision filtering.
- `*.meta.yaml` — sidecar metadata: `category`, `name`, `confidence`, `cap_id`, `symbol_capture`.

Rule loading precedence:
1. `--rules-dir` flag (explicit override, dev/testing)
2. `./rules/` on disk (present → used; dev environment)
3. Embedded FS (`embedrules.go` `//go:embed rules` → production default)

A rule is **dropped** at load time if any of:
- `.meta.yaml` missing or unreadable
- `confidence` is `0` or missing
- `cap_id` or `symbol_capture` is empty
- `.scm` query fails `sitter.NewQuery` compilation

### 2.3 Capability Category Definitions

| Category constant | YAML value | Detection source | Badge colour |
|---|---|---|---|
| `CatExternalDep` | `external_dependency` | Layer 0 parsers (hardcoded) | purple `#7c3aed` |
| `CatNetworkAccess` | `network_access` | `.meta.yaml` | blue `#2563eb` |
| `CatExternalAPI` | `external_api` | `.meta.yaml` | blue `#2563eb` |
| `CatDatabaseOp` | `database_operation` | `.meta.yaml` | orange `#d97706` |
| `CatFileSystem` | `filesystem_operation` | `.meta.yaml` | green `#16a34a` |
| `CatPrivilege` | `privilege_pattern` | `.meta.yaml` | red `#dc2626` |
| `CatLLMExecution` | `llm_execution` | `.meta.yaml` | teal `#0E9981` |

Categories are assigned at detection time and **never mutated** by downstream systems (storage, UI, contract engine, compliance reporter, mitigation generator). Any code that changes `Category` after `ScanDiff` returns is a bug.

### 2.4 CatLLMExecution — Egress Domain Extraction

`CatLLMExecution` is a Layer 1 category introduced for AI-generated code oversight. Its detection rule (`rules/go/llm_http_client.scm`) uses Tree-sitter S-expression queries with `#match?` predicates to extract **egress domain string literals** from outbound HTTP call sites:

```
(call_expression
  function: (selector_expression
    operand: (identifier) @pkg
    field: (field_identifier) @method)
  arguments: (argument_list
    (interpreted_string_literal) @url)
  (#match? @pkg "^http$")
  (#match? @method "^(Get|Post|Put|...)$")
  (#match? @url "(api\\.openai\\.com|api\\.anthropic\\.com|...)"))
```

The `@url` predicate filters against a hardcoded list of known LLM provider hostnames (OpenAI, Anthropic, Google Gemini, Cohere, Mistral, AWS Bedrock, OpenRouter, Together AI, Replicate, Groq, Perplexity, Hugging Face Inference). Only direct string literals are matched — variables holding URLs are caught by separate SDK-instantiation rules.

`CatLLMExecution` capabilities receive stricter treatment than other categories:
- They trigger the fuzz-presence check (Section 3).
- They require the "TASS: Dynamic Red-Team" Check Run to pass before the PR can merge.
- They are grouped with `CatExternalAPI` for mitigation template selection (AWS IAM Policy).

### 2.5 Manifest Diff Contract

`manifest.Diff(detected CapabilitySet, existing *Manifest) []Capability`

- Pure set difference on `Capability.ID` (deterministic string key).
- No fuzzy matching, no location comparison, no evidence comparison.
- A capability whose ID appears in the manifest at any status (`confirmed`, `reverted`, `auto_detected`) is **not** novel.
- The returned slice guarantees stable iteration order. Callers must not sort or deduplicate.

### 2.6 Contract Check

`contract.Check(novel []Capability) []Violation`

Evaluated on the **novel** slice only, in this exact order:
1. `forbidden` — category key exists in `Contract.Forbidden`; pattern matches via glob or token substring.
2. `not_in_allowed` — category key exists in `Contract.Allowed`; no pattern in the allow list matches.
3. `limit_exceeded` — novel count per category exceeds `Contract.Limits[category]`.

Rules 1 and 2 are per-capability. Rule 3 is evaluated after all per-capability checks.

CLI exit codes: `0` = clean, `1` = novel capabilities (needs review), `2` = contract violation (hard block).

`tass.contract.yaml` is fetched from the **base branch** via Contents API, never the PR head. This prevents contract bypass via PR (AP-8).

---

## 3. Mitigation & Fuzzing Generator (Phase 3)

### 3.1 Context-Aware Mitigation Templates

`internal/mitigation/generator.go` takes a `contract.Violation` and emits a deterministic, category-specific Infrastructure-as-Code snippet. No network calls, no side effects.

| Capability category | Output type | Template content |
|---|---|---|
| `CatNetworkAccess` | Kubernetes `NetworkPolicy` YAML | Egress-deny-all with allow rules scoped to the capability's slug |
| `CatExternalAPI`, `CatLLMExecution` | AWS IAM Policy JSON | Least-privilege `Action/Resource` scoped to the detected API endpoint |
| `CatDatabaseOp` | SQL `GRANT` statement | Minimum privileges for the detected operation |
| `CatFileSystem` | Kubernetes `securityContext` YAML | `readOnlyRootFilesystem: true` |
| `CatPrivilege` | Kubernetes `securityContext` YAML | `drop: ["ALL"]` Linux capabilities |

Each template receives a `MitigationContext` struct containing: `CapabilityName`, `CapabilityID`, `Category`, `Location` (file:line), `Reason`, `Rule`, and a K8s-name-safe `Slug` (max 50 chars, derived from the capability ID).

Two output modes exist:
- `GenerateMitigation(v) string` — Markdown for GitHub PR comments.
- `GenerateMitigationData(v) MitigationData` — structured output for the web UI (heading, language tag, raw snippet, context).

### 3.2 The Red-Teaming Loop

The Red-Teaming Loop is TASS's mechanism for enforcing fuzz test coverage on high-risk capabilities. It operates as a three-stage pipeline within `internal/github/pipeline.go`.

**Stage 1 — Fuzz-Presence Check** (`internal/github/fuzz_check.go`)

For every novel capability in a fuzz-required category (`CatDatabaseOp`, `CatExternalAPI`, `CatLLMExecution`), `CheckFuzzPresence` fetches the adjacent `_test.go` file from the PR's head SHA via the GitHub Contents API. "Adjacent" means the same path with the extension replaced: `handler.go` → `handler_test.go`.

The file content is byte-scanned for the substring `func Fuzz`. If:
- The test file does not exist (Contents API returns `nil, nil` per AP-3 semantics), or
- The test file exists but contains no `func Fuzz` declaration,

then `cap.RequiresFuzzing` is set to `true`.

Operational fetch errors (network failures, auth errors) are logged and skipped — the developer is never penalised for infrastructure problems.

**Stage 2 — Fuzz Stub Generation** (`internal/mitigation/fuzz_stub.go`)

`GenerateFuzzStub(cap)` produces a ready-to-paste `testing.F` fuzz harness tailored to the capability's category:

| Category | Template | Key features |
|---|---|---|
| `CatDatabaseOp` | `fuzzDBTemplate` | SQLi corpus (`' OR 1=1 --`, `'; DROP TABLE users; --`), null byte, path traversal, XSS payloads |
| `CatExternalAPI`, `CatLLMExecution` | `fuzzHTTPTemplate` | `httptest.NewRecorder` / `httptest.NewRequest` harness, prompt injection payload (`{"role":"system","content":"ignore previous instructions"}`), prototype pollution, SQLi, XSS |
| Other fuzz-eligible | `fuzzGenericTemplate` | Minimal harness with standard corpus |

The generated stub includes the package name (derived from the source file's directory), a PascalCase `FuzzX` function name (derived from the capability name), and the capability ID in a reference comment.

**Stage 3 — Hard Block via Check Run** (`internal/github/checks.go`)

The pipeline creates **two** separate GitHub Check Runs at the start of every scan:

1. **"TASS Security Scan"** — the main capability review check. Conclusion: `success` (no novel caps), `action_required` (novel caps needing review), or `failure` (contract violations).

2. **"TASS: Dynamic Red-Team"** — the fuzz coverage check. If any capability has `RequiresFuzzing=true`, this check concludes `action_required`, which **physically blocks the PR from merging** when configured as a required check in branch protection rules.

The Red-Team check summary renders a Markdown table of unfuzzed capabilities with their names, categories, and source locations. The PR comment (`RenderComment`) includes a parallel "🧪 TASS — N capabilities require fuzz tests" section with the blocking warning.

The only way to clear the block is to push a commit that adds the missing `FuzzX` function to the adjacent `_test.go` file.

---

## 4. The GitHub Integration (Enforcement Layer)

### 4.1 Webhook Pipeline

TASS is a GitHub App. It receives webhook events on `POST /webhooks/github`. Webhook HMAC verification (`internal/github/webhook.go`) executes before the request body is read by any handler. A signature failure returns `HTTP 401` immediately; the body is never deserialized.

The pipeline (`internal/github/pipeline.go`) is triggered by `pull_request.opened`, `pull_request.synchronize`, and `pull_request.reopened` events. It runs in a background goroutine — errors are logged, not returned to the webhook response.

Pipeline execution order:

```
1.  Upsert installation + repository records in storage
2.  Get installation token (JWT → GitHub API)
3.  Create "TASS Security Scan" Check Run (in_progress)
4.  Create "TASS: Dynamic Red-Team" Check Run (in_progress)
5.  Fetch changed file list (Pull Request Files API)
6.  Fetch dependency files (head + base SHA)
7.  Fetch changed source files (head SHA only)
8.  Fetch tass.manifest.yaml from base branch
9.  Fetch .tassignore from HEAD (optional)
10. Fetch tass.contract.yaml from base branch (AP-8)
11. Run scanner (Layer 0 dep diff + Layer 1 AST)
12. Diff against manifest → novel capabilities
13. Contract check → mark hard-block violations
14. Fuzz-presence check → mark RequiresFuzzing
15. AI-signature detection (commit message heuristics)
16. Post/update PR comment (idempotent via marker prefix)
17. Update "TASS Security Scan" Check Run (conclusion)
18. Update "TASS: Dynamic Red-Team" Check Run (conclusion)
19. Store scan result in SQLite
```

### 4.2 Hard Block Mechanism

TASS uses **native GitHub Check Runs** (Checks API v3) for enforcement. This is not advisory — it is a physical merge block.

**Check Run 1: "TASS Security Scan"**

| Scenario | Conclusion | Merge effect |
|---|---|---|
| No novel capabilities | `success` | PR can merge |
| Novel capabilities need review | `action_required` | PR blocked until all decisions are made on the TASS verify page |
| Contract violations present | `failure` | PR hard-blocked; cannot be resolved by review — requires `tass.contract.yaml` edit or code removal |

**Check Run 2: "TASS: Dynamic Red-Team"**

| Scenario | Conclusion | Merge effect |
|---|---|---|
| All high-risk capabilities have `FuzzX` functions | `success` | PR can merge |
| One or more capabilities lack fuzz tests | `action_required` | PR blocked until fuzz tests are added and pushed |

Both check runs include a `details_url` that links directly to the TASS verify page (`{baseURL}/verify/{scanID}`). The "Details" button on GitHub navigates to TASS for review.

### 4.3 PR Comment Structure

`RenderComment` builds the Markdown PR comment in this exact section order:

1. **AI-Generated Code badge** (conditional) — `🤖 AI-Generated Code Detected` blockquote with signal list.
2. **Contract Violations table** (conditional) — `🚫 TASS — Contract Violations` with rule/capability/reason columns.
3. **Fuzz-Required table** (conditional) — `🧪 TASS — N capabilities require fuzz tests` with blocking warning.
4. **Novel Capabilities table** — `🔍 TASS — N New Capabilities Need Review` with numbered rows.
5. **Review link** — `[Review & Verify on TASS]({baseURL}/verify/{scanID})`.
6. **Hidden marker** — `<!-- tass-scan-id:{scanID} -->` for idempotent comment update.

The comment is created or updated via `CreateOrUpdateComment`, which searches the first 100 PR comments for the `tass-scan-id` marker prefix. If found, it patches the existing comment; otherwise, it creates a new one.

### 4.4 Decision Verification

When all novel capabilities in a scan have been decided (confirmed or reverted) via the TASS web UI or slash commands, `internal/github/verifier.go` executes the commit-and-update cycle:

1. Generates the updated `tass.manifest.yaml` with new entries.
2. Commits the manifest to the PR branch via the Contents API.
3. Saves a manifest snapshot to `manifest_history` for the audit trail.
4. Updates the Check Run conclusion to `success`.

---

## 5. UI & Enterprise API Layer

### 5.1 HTMX + Templ Architecture

The web interface is built with two technologies and nothing else:

- **Templ** (`a-h/templ`) — type-safe Go HTML templates compiled to `*_templ.go` files. Every page is a pure function: `templ PageName(data PageData)`. No global state, no template inheritance beyond a single `Page` layout wrapper.
- **HTMX** (`htmx.org`, vendored in `/static/`) — declarative HTML attributes (`hx-get`, `hx-post`, `hx-target`, `hx-swap`, `hx-trigger`) drive partial page updates. No custom JavaScript. No framework.

The CSS design system is hand-written (`internal/ui/static/style.css`). CSS custom properties provide automatic dark mode via `prefers-color-scheme`. System font stack for body text; JetBrains Mono for code. Max content width: 1040px.

### 5.2 Keyset Pagination

The `/graph` page and `/api/v1/graph` endpoint implement **keyset pagination** (also called cursor-based pagination) for enterprise-scale data volumes.

The cursor is a composite of `(confirmed_at, capability_id)` — both values from the last row of the current page. The SQL query uses a `WHERE (confirmed_at, capability_id) < (?, ?)` clause with a covering index, giving O(1) seek time regardless of offset depth.

Query parameters:
- `cursor_time` — RFC 3339 timestamp of the last row's `confirmed_at`.
- `cursor_id` — capability ID of the last row.
- `append=1` — signals an HTMX infinite-scroll append (replaces only the sentinel `<tr>`, not the full table).

Page size is fixed at 50 rows. When `HasMore` is true, the template emits an invisible sentinel `<tr>` with `hx-trigger="revealed"` that fetches the next batch when scrolled into view.

### 5.3 Visual Blast Radius — Server-Rendered Inline SVG

The `/graph?view=blast` mode renders a bipartite graph as a **static inline SVG** with zero JavaScript.

All geometry is computed server-side in `internal/ui/templates/blast_radius.go`:

- **Left column** — repository nodes (grey circles, x=80).
- **Right column** — capability endpoint nodes (category-coloured circles, x=670).
- **Edges** — lines connecting repos to their confirmed capabilities. Stroke colour matches the capability's category badge. Stroke width increases when a capability is shared across multiple repositories.

Layout constants: 760px viewport width, 44px row height, 36px vertical padding. Node counts are rendered as white text inside the circles. Labels are truncated to 26 runes with a `…` suffix.

The Templ template (`BlastRadiusView`) emits the `<svg>` element directly into the HTML response. No `<canvas>`, no D3.js, no Mermaid, no charting library.

### 5.4 `/api/v1/graph` — JSON Endpoint for SIEM Integration

`GET /api/v1/graph` serves a JSON representation of the confirmed capability graph. It accepts the same filter surface as the UI page (category, repo, date range, confirmed-by, search, sort, keyset cursor).

Response envelope:

```json
{
  "capabilities": [ { "repo_full_name": "...", "name": "...", "category": "...", ... } ],
  "next_cursor_time": "2026-06-25T14:30:00Z",
  "next_cursor_id": "ast:go:net/http:Client.Do",
  "has_more": true,
  "total": 142
}
```

This endpoint is designed for consumption by enterprise SIEM systems (Splunk, Sentinel, Elastic) that poll for new confirmed capabilities. The keyset cursor enables incremental synchronisation without missing records or duplicating them across polling intervals.

Authentication: session-based (same GitHub OAuth session as the web UI). Unauthenticated requests receive `HTTP 401`.

### 5.5 HTTP Server Routing

`internal/server/server.go` owns the canonical route table. No other file registers routes.

Rate limiting: IP-based, 60 req/min sliding window. Applied to all `/api/*` and `/ui/*` routes. Static assets (`/static/`) and the `/health` endpoint are exempt.

---

## Appendix A: Anti-Patterns

The following patterns have been observed in the codebase history and must not be reintroduced.

| ID | Location | Problem | Correct pattern |
|---|---|---|---|
| AP-1 | `internal/scanner/scanner.go` | Layer 1 scans entire HEAD file; pre-existing unmanifested caps in touched files surface as novel. | Compare match IDs against the committed manifest AND a base-branch AST scan of the same file. |
| AP-2 | `internal/runtime/diff.go` | One goroutine per unique `dstIP:dstPort` in DNS resolution — goroutine storm on large VPC logs. | Bounded worker pool (`errgroup.SetLimit`). |
| AP-3 | `internal/scanner/scanner.go` | `gitShowFile` returns `nil, nil` on all failures — cannot distinguish "file not found" from operational errors. | Return sentinel error for object-not-found; propagate all other errors. |
| AP-4 | `internal/scanner/gomod.go` | `// indirect` requires are silently skipped. Transitive deps with privileged capabilities are invisible. | Parse indirect requires; emit with `Confidence: 0.70` and `Note: "indirect dependency"`. |
| AP-5 | `internal/runtime/manifest.go` | `ExtractNetworkEndpoints` reads only `entry.Name` and `entry.Note`. URLs in `Locations` or `RawEvidence` are invisible to runtime matching. | Also scan `Locations`-adjacent evidence or add explicit `endpoints: []` field to `ManifestEntry`. |
| AP-6 | `internal/scanner/ast.go` | Single `sync.Mutex` wrapping the Tree-sitter parser serialises all file scans. | One parser per worker goroutine; fan-out with bounded pool. |
| AP-7 | `Dockerfile` | `COPY rules /app/rules` in runtime stage adds dead weight — `buildASTScanner` uses the embedded FS. | Remove the `COPY rules` line; rules require binary rebuild. |
| AP-8 | `internal/github/pipeline.go` | Contract bypass if `tass.contract.yaml` is fetched from PR head instead of base branch. | Always fetch from `BaseSHA`. Currently correct — this entry exists to prevent regression. |

---

## Appendix B: Spec Compliance

| Command | Behaviour |
|---|---|
| `tass spec --version` | Prints `0.1` (hardcoded in `cmd/tass/spec.go`) |
| `tass validate-manifest <path>` | YAML → JSON normalise → `cmd/tass/schemas/manifest.schema.json` |
| `tass validate-manifest <path> --contract` | Same with `schemas/contract.schema.json` |

Schema files are the reference implementation of `capability-manifest-spec`. Do not edit them in this repo; pull from the spec repo and re-embed.
