## internal/server

### internal/server/audit_adapter.go — 39 LOC
**Exports:** `NewAuditEmitter`
**Internal imports:** `internal/audit`, `internal/storage`
**Third-party imports:** None

### internal/server/audit_handler.go — 204 LOC
**Exports:** `AuditGovernanceAPIHandler`, `NewAuditGovernanceAPIHandler`
**Internal imports:** `internal/auth`, `internal/compliance`, `internal/storage`, `internal/ui/templates`
**Third-party imports:** None

### internal/server/audit.go — 254 LOC
**Exports:** `AuditHandler`, `NewAuditHandler`, `ChainVerifyHandler`, `NewChainVerifyHandler`, `AuditNDJSONHandler`, `NewAuditNDJSONHandler`
**Internal imports:** `internal/audit`, `internal/storage`
**Third-party imports:** None

### internal/server/cbom.go — 362 LOC
**Exports:** `CBOM`, `CBOMSummary`, `ScanCoverage`, `CBOMEntry`, `NewCBOMHandler`, `BuildCBOM`
**Internal imports:** `internal/storage`
**Third-party imports:** `github.com/tass-security/tass/pkg/contracts`, `gopkg.in/yaml.v3`

### internal/server/cbom_test.go — 799 LOC
**Exports:** `TestBuildCBOM_AllFiveStates`, `TestBuildCBOM_CoverageGaps`, `TestBuildCBOM_EmptyGapsNotNil`, `TestBuildCBOM_ObservedAt`, `TestBuildCBOM_TASSSince`, `TestBuildCBOM_SpecFields`, `TestBuildCBOM_BasedlinedThenUnreviewedMerged`, `TestBuildCBOM_BackfillGuardDegradesSafe`, `TestBaselineScan_BothExist_UnionShown`, `TestBaselineScan_SamePathBothGaps_BaselineWins`, `TestBaselineScan_FirstrunOnly_ShowsBaselineGaps`, `TestBaselineScan_TASSSincePopulates`, `TestBuildCBOM_BaselinePending`, `TestBuildCBOM_BaselineInProgress`, `TestBuildCBOM_BaselineComplete`
**Internal imports:** `internal/server`, `internal/storage`
**Third-party imports:** `github.com/tass-security/tass/pkg/contracts`

### internal/server/cbom_transitive_test.go — 301 LOC
**Exports:** `TestBuildCBOM_LockfileIntroductionBaselinesTransitiveCaps`, `TestBuildCBOM_MarkEvidenceLapsed_OverridesNote`, `TestBuildCBOM_GapTransitiveUnanalyzed_AppearsInScanCoverage`, `TestBuildCBOM_TransitiveDepNote`, `TestBuildCBOM_TransitiveDepCapAttributes`
**Internal imports:** `internal/server`, `internal/storage`
**Third-party imports:** `github.com/tass-security/tass/pkg/contracts`

### internal/server/compliance.go — 227 LOC
**Exports:** `ComplianceHandler`, `NewComplianceHandler`
**Internal imports:** `internal/audit`, `internal/auth`, `internal/compliance`, `internal/storage`, `internal/ui/templates`
**Third-party imports:** None

### internal/server/fuzz_stub.go — 67 LOC
**Exports:** `FuzzStubHandler`, `NewFuzzStubHandler`
**Internal imports:** `internal/mitigation`, `internal/storage`
**Third-party imports:** `github.com/tass-security/tass/pkg/errs`

### internal/server/fuzz_stub_test.go — 125 LOC
**Exports:** `TestFuzzStubHandler_KnownID_Returns200`, `TestFuzzStubHandler_UnknownID_Returns404`, `TestFuzzStubHandler_NonFuzzCategory_Returns422`, `TestFuzzStubHandler_MethodNotAllowed`, `TestFuzzStubHandler_MissingCapabilityID_Returns400`
**Internal imports:** `internal/server`
**Third-party imports:** `github.com/tass-security/tass/pkg/contracts`, `github.com/tass-security/tass/pkg/errs`

### internal/server/import.go — 210 LOC
**Exports:** `ImportRequest`, `ImportResponse`, `ImportHandler`, `NewImportHandler`
**Internal imports:** `internal/storage`
**Third-party imports:** `github.com/tass-security/tass/pkg/contracts`

### internal/server/middleware.go — 34 LOC
**Exports:** `LoggingMiddleware`
**Internal imports:** None
**Third-party imports:** None

### internal/server/mitigation.go — 77 LOC
**Exports:** `MitigationHandler`, `NewMitigationHandler`
**Internal imports:** `internal/mitigation`, `internal/storage`
**Third-party imports:** `github.com/tass-security/tass/pkg/errs`

### internal/server/policy.go — 99 LOC
**Exports:** `PolicyHandler`, `NewPolicyHandler`
**Internal imports:** `internal/policy`, `internal/storage`
**Third-party imports:** `github.com/tass-security/tass/pkg/manifest`

### internal/server/ratelimit.go — 105 LOC
**Exports:** `RateLimitMiddleware`
**Internal imports:** None
**Third-party imports:** None

### internal/server/reconcile.go — 95 LOC
**Exports:** `DispositionHandler`, `NewDispositionHandler`
**Internal imports:** `internal/auth`, `internal/storage`
**Third-party imports:** None

### internal/server/reconcile_test.go — 53 LOC
**Exports:** `TestDispositionHandler_Anonymous_Returns401`, `TestDispositionHandler_MethodNotAllowed`
**Internal imports:** `internal/auth`, `internal/server`
**Third-party imports:** None

### internal/server/runtime_verify.go — 133 LOC
**Exports:** `RuntimeVerifyHandler`, `NewRuntimeVerifyHandler`
**Internal imports:** `internal/runtime`, `internal/runtime/parsers`
**Third-party imports:** `github.com/tass-security/tass/pkg/manifest`

### internal/server/server.go — 173 LOC
**Exports:** `Server`, `New`, `Handlers`, `RequireAuthMiddleware`, `BuildMux`
**Internal imports:** `internal/auth`
**Third-party imports:** None

### internal/server/stats.go — 61 LOC
**Exports:** `StatsHandler`, `NewStatsHandler`
**Internal imports:** `internal/storage`
**Third-party imports:** None

### internal/server/unreviewed.go — 94 LOC
**Exports:** `UnreviewedHandler`, `NewUnreviewedHandler`
**Internal imports:** `internal/auth`, `internal/storage`
**Third-party imports:** None

### internal/server/verify.go — 103 LOC
**Exports:** `VerifyHandler`, `NewVerifyHandler`
**Internal imports:** `internal/auth`
**Third-party imports:** `github.com/tass-security/tass/pkg/contracts`

### internal/server/verify_test.go — 469 LOC
**Exports:** `TestVerifyHandler_Anonymous_OK`, `TestVerifyHandler_Confirm_AllDecided`, `TestVerifyHandler_Revert_AllDecided`, `TestVerifyHandler_InvalidDecision`, `TestVerifyHandler_MissingCapID`, `TestVerifyHandler_MissingScanID`, `TestVerifyHandler_MethodNotAllowed`, `TestVerifyHandler_OAuthSessionOverride`, `TestVerifyHandler_DecideBadDecision`, `TestVerifyHandler_DecideUnknownScan`
**Internal imports:** `internal/server`, `internal/storage`
**Third-party imports:** `github.com/tass-security/tass/internal/github`, `github.com/tass-security/tass/pkg/contracts`
