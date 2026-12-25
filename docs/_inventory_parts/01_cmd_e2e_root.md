## cmd/tass

### cmd/tass/main.go — 128 LOC
**Exports:** `main`
**Internal imports:** None
**Third-party imports:** None

### cmd/tass/scan.go — 341 LOC
**Exports:** `runScan`, `exportResults`, `gitCurrentBranch`, `gitRemoteRepo`, `runGit`, `isNoGitError`, `isYAMLError`
**Internal imports:** `internal/contract`, `internal/scanner`, `pkg/contracts`, `pkg/manifest`
**Third-party imports:** `github.com/fatih/color`, `github.com/tass-security/tass/internal/contract`

### cmd/tass/serve.go — 258 LOC
**Exports:** `runServe`
**Internal imports:** `internal/auth`, `internal/github`, `internal/notifications`, `internal/scanner`, `internal/server`, `internal/storage`, `internal/ui`
**Third-party imports:** None

### cmd/tass/runtime.go — 140 LOC
**Exports:** `runVerifyRuntime`, `parseSince`
**Internal imports:** `internal/runtime`, `internal/runtime/parsers`, `pkg/manifest`
**Third-party imports:** None

### cmd/tass/ingest.go — 125 LOC
**Exports:** `runIngest`, `runIngestClaudeSecurity`, `extractRevisionTag`
**Internal imports:** `internal/ingest`, `internal/ingest/claudesecurity`, `internal/storage`, `pkg/errs`
**Third-party imports:** None

### cmd/tass/reconcile.go — 199 LOC
**Exports:** `runReconcile`, `printReconcileText`
**Internal imports:** `internal/runtime`, `internal/runtime/parsers`, `internal/storage`, `pkg/manifest`
**Third-party imports:** None

### cmd/tass/seed.go — 268 LOC
**Exports:** `runSeed`
**Internal imports:** `internal/storage`, `pkg/contracts`
**Third-party imports:** None

### cmd/tass/policy.go — 83 LOC
**Exports:** `runPolicy`
**Internal imports:** `internal/policy`, `pkg/manifest`
**Third-party imports:** `github.com/fatih/color`

### cmd/tass/spec.go — 143 LOC
**Exports:** `runSpec`, `runValidateManifest`, `printValidationErrors`, `normalizeYAML`
**Internal imports:** None
**Third-party imports:** `github.com/santhosh-tekuri/jsonschema/v5`, `gopkg.in/yaml.v3`

### cmd/tass/compliance_cmd.go — 164 LOC
**Exports:** `runCompliance`, `printComplianceUsage`
**Internal imports:** `internal/compliance`, `internal/storage`
**Third-party imports:** None

### cmd/tass/init.go — 91 LOC
**Exports:** `runInit`, `plural`
**Internal imports:** `internal/scanner`, `pkg/manifest`
**Third-party imports:** `github.com/fatih/color`

### cmd/tass/export_cbom.go — 86 LOC
**Exports:** `runExportCBOM`
**Internal imports:** `internal/server`, `internal/storage`
**Third-party imports:** `gopkg.in/yaml.v3`

### cmd/tass/mitigate.go — 55 LOC
**Exports:** `runMitigate`
**Internal imports:** `internal/mitigation`, `internal/storage`, `pkg/errs`
**Third-party imports:** None

### cmd/tass/fuzz_stub.go — 59 LOC
**Exports:** `runFuzzStub`, `atHint`
**Internal imports:** `internal/mitigation`, `internal/storage`, `pkg/errs`
**Third-party imports:** None

### cmd/tass/scanner_builder.go — 49 LOC
**Exports:** `buildASTScanner`
**Internal imports:** `internal/scanner`
**Third-party imports:** (module-level import: `github.com/tass-security/tass`)

## e2e

### e2e/init_test.go — 247 LOC
**Exports:** `TestVersionFlag`, `TestInitSyntheticGoMod`, `TestInitNoGoMod`, `TestInitMultipleGoMod`, `TestInitManifestRoundTrip`
**Internal imports:** `pkg/manifest`
**Third-party imports:** None

### e2e/platform_test.go — 407 LOC
**Exports:** `TestPhase3_FullFlow`, `TestPhase3_AllReverts`
**Internal imports:** `internal/github`, `internal/scanner`, `internal/server`, `internal/storage`, `pkg/contracts`
**Third-party imports:** None

### e2e/scan_test.go — 275 LOC
**Exports:** `TestScanCleanRepo`, `TestScanNewDep`, `TestScanRemovedDep`, `TestScanJSONFormat`, `TestScanNoManifest`, `TestScanOwnRepo`
**Internal imports:** `pkg/contracts`
**Third-party imports:** None

## repo root

### embedrules.go — 23 LOC
**Exports:** `RulesFS`
**Internal imports:** None
**Third-party imports:** None
