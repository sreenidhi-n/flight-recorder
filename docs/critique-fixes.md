# Critique Fixes — TASS Self-Scan Correctness

Two structural bugs were identified during a critique pass on 2026-07-22.
Both were independently visible in `tass.manifest.yaml`, the only file a
new user sees after running `tass init`. Fixed in the same session.

---

## Fix 1: HTTP client detection (false negative on TASS's own GitHub calls)

### What was wrong

`rules/go/http_client.scm` only matched the Go stdlib convenience functions
(`http.Get`, `http.Post`, `http.Head`, etc.) where the package identifier is
the literal string `"http"`. Production Go code rarely uses those — it builds
a `*http.Request` with `http.NewRequest` or `http.NewRequestWithContext` and
calls `client.Do(req)` on a configured `*http.Client`.

Tree-sitter has no type inference, so it cannot follow that a variable named
`client` holds a `*http.Client`. The rule could never catch `client.Do(req)`.

**Consequence on TASS's own codebase:** TASS makes HTTP calls to the GitHub
API in at least 7 places (`internal/github/app.go`, `checks.go`, `comments.go`,
`fetch.go`, `install.go`, `internal/auth/oauth.go`). Every one of them uses
`http.NewRequestWithContext`. The previous manifest listed zero `network_access`
capabilities from AST scanning. A GitHub App with no detected outbound HTTP
is the most glaring false negative possible.

### What was fixed

Added `NewRequest` and `NewRequestWithContext` to the method match list in
`rules/go/http_client.scm`. These are the mandatory prerequisite for every
`client.Do(req)` call — you cannot make an HTTP request via a custom client
without first constructing a `*http.Request`. Detecting the construction site
captures the same semantic signal with no false positives.

```diff
-  (#match? @method "^(Get|Post|Put|Delete|Head|Do|PostForm)$"))
+  (#match? @method "^(Get|Post|Put|Delete|Head|PostForm|NewRequest|NewRequestWithContext)$"))
```

### Result after fix

The regenerated manifest now includes:

```yaml
- id: ast:go:net/http:client:NewRequestWithContext
  name: HTTP client outbound request (NewRequestWithContext)
  category: network_access
  locations:
    - file: internal/auth/oauth.go      line: 166
    - file: internal/auth/oauth.go      line: 197
    - file: internal/github/app.go      line: 203
    - file: internal/github/checks.go   line: 209
    - file: internal/github/comments.go line: 281
    - file: internal/github/fetch.go    line: 64
    - file: internal/github/install.go  line: 25

- id: ast:go:net/http:client:NewRequest
  name: HTTP client outbound request (NewRequest)
  category: network_access
  locations:
    - file: cmd/tass/scan.go line: 244
```

---

## Fix 2: Manifest ID format, categories, and absolute paths

### What was wrong

The committed `tass.manifest.yaml` was generated with a different version of
the scanner than the one currently in the repo. Three symptoms:

**A. Wrong ID format.** The manifest had IDs like:
```
ast:go:exec_cmd:init_test.go:148
```
The current `ast.go` generates IDs as:
```
ast:{lang}:{cap_id}:{symbol}   →   ast:go:os/exec:subprocess:Command
```
`manifest.Diff` matches on ID equality. Running `tass scan` against the
stale manifest would report every capability as "novel" because no IDs match.
The baseline was functionally useless for diffing.

**B. Wrong categories.** The manifest listed `exec.Command` under
`category: external_api`. The current `exec_cmd.meta.yaml` correctly defines
it as `privilege_pattern`. The stale manifest was generated before the
meta.yaml was updated.

**C. Absolute local paths.** Location entries read:
```
file: /Users/Sreenidhi/Desktop/flight-recorder/internal/storage/storage.go
```
These paths are meaningless in CI, on other developers' machines, and in any
committed file viewed on GitHub. The current scanner correctly produces
repo-relative paths via `relPath(repoRoot, path)` — the manifest was just
never regenerated after that fix landed.

**D. Test file noise.** The old manifest included 20+ entries from
`e2e/init_test.go` and `internal/scanner/scanner_test.go` — every
`exec.Command(...)` call that runs the `tass` binary during e2e tests. These
are test harness calls, not production capabilities.

### What was fixed

**2a.** Created `.tassignore` in the repo root to exclude test files before
re-running `tass init`:

```gitignore
*_test.go
e2e/
vendor/
node_modules/
.venv/
venv/
dist/
build/
.history/
```

**2b.** Re-ran `tass init` with the current binary. The new manifest uses the
current ID format, correct categories, and repo-relative paths throughout.

### Result after fix

| Metric | Before | After |
|---|---|---|
| Total AST capabilities | 51 | 9 |
| ID format | `rule_name:file:line` | `cap_id:symbol` |
| `exec.Command` category | `external_api` | `privilege_pattern` |
| Location paths | absolute (`/Users/Sreenidhi/...`) | relative (`internal/...`) |
| Test file entries | 20+ | 0 |
| HTTP calls detected | 0 | 2 (NewRequest + NewRequestWithContext) |

---

## Known remaining limitations (not fixed here)

**Import aliasing.** All rules match on the import alias name, not the module
path. `import httpx as requests; requests.get(url)` fires the wrong rule.
`from requests import get; get(url)` fires no rule. This is a fundamental
Tree-sitter constraint — it cannot do type inference or import resolution.

**Capability types, not instances.** Once a capability type (e.g.,
`network_access/NewRequestWithContext`) is confirmed in the manifest, new
call sites of the same type do not trigger review. This is the intended
design, but it means adding a new external endpoint (a new
`http.NewRequestWithContext` call to a different host) is invisible if the
type is already known. The manifest tracks WHAT the code CAN do, not every
place where it does it.

**`from openai import OpenAI; OpenAI()` not detected.** The `ai_clients.scm`
matches `openai.OpenAI()` (qualified attribute access) but not bare
constructor calls after a `from ... import` statement. This is a known gap
in the Python AI client rule.
