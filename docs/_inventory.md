# TASS Source Inventory

Structural metadata only — no behavioral descriptions. Generated from a directory-by-directory scan of every `.go` file in the repo (excluding `.git`, `.history`, `.claude`, and the archived `v0.2.1/` tree).

- **Module:** `github.com/tass-security/tass`
- **Total Go files:** 169
- **Total LOC across source:** ~35,000 (rough)
- **Grouped by:** top-level directory

Each entry lists:
- Path (relative to repo root)
- Line count (`wc -l`)
- Exported symbols (uppercase-first identifiers; `Test*`/`Benchmark*`/`Fuzz*` for test files)
- Direct internal imports (shortened from `github.com/tass-security/tass/...` to `internal/...` / `pkg/...`)
- Third-party imports (anything outside stdlib and this module)

---


# Part 1 — cmd/tass, e2e, repo root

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

---

# Part 2 — audit, auth, compliance, contract

## internal/audit

### internal/audit/log.go — 216 LOC
**Exports:** `Action`, `ActionScanTriggered`, `ActionCapabilityConfirmed`, `ActionCapabilityReverted`, `ActionManifestEdited`, `ActionPolicyGenerated`, `ActionComplianceReportGenerated`, `ActionPermissionDenied`, `ActionSlashCommandInvoked`, `ActionAuditExported`, `RetentionDays`, `ActorInfo`, `WithActor`, `ActorFrom`, `ActorFromRequest`, `AuditEvent`, `Storer`, `Emitter`, `NewEmitter`, `RedactCode`
**Internal imports:** (none)
**Third-party imports:** `github.com/google/uuid`

### internal/audit/chain.go — 192 LOC
**Exports:** `HashInput`, `CanonicalJSON`, `ComputeHash`, `VerifyResult`, `ChainRow`, `VerifyChain`
**Internal imports:** (none)
**Third-party imports:** (none)

### internal/audit/chain_test.go — 149 LOC
**Exports:** `TestVerifyChain_ValidChain`, `TestVerifyChain_ModifiedRow`, `TestVerifyChain_DeletedRow`, `TestVerifyChain_Empty`, `TestCanonicalJSON_Determinism`, `TestRedactCode_SourceCodeRedacted`, `TestRedactCode_NormalContent_Unchanged`
**Internal imports:** (none)
**Third-party imports:** (none)

## internal/auth

### internal/auth/auth.go — 3 LOC
**Exports:** (none — package stub)
**Internal imports:** (none)
**Third-party imports:** (none)

### internal/auth/middleware.go — 53 LOC
**Exports:** `WithSession`, `RequireAuth`, `SessionFrom`, `SessionFromStore`
**Internal imports:** (none)
**Third-party imports:** (none)

### internal/auth/oauth.go — 219 LOC
**Exports:** `OAuthConfig`, `OAuthHandler`, `NewOAuthHandler`
**Internal imports:** (none)
**Third-party imports:** (none)

### internal/auth/rbac.go — 302 LOC
**Exports:** `Role`, `RoleNone`, `RoleViewer`, `RoleDeveloper`, `RoleApprover`, `RoleAdmin`, `ParseRole`, `DeniedError`, `PermFetcher`, `PermCache`, `NewPermCache`, `RequireRoleMiddleware`, `EnforceInHandler`, `HasMinRoleOnAnyRepo`, `WriteForbiddenJSON`
**Internal imports:** (none)
**Third-party imports:** (none)

### internal/auth/rbac_test.go — 294 LOC
**Exports:** `TestParseRole`, `TestEnforce_RoleMatrix`, `TestPermCache_TenantIsolation`, `TestPermCache_TTLExpiry`, `TestPermCache_ConcurrentAccess`, `TestRequireRoleMiddleware_Forbidden`, `TestRequireRoleMiddleware_Allowed`, `TestDeniedError_IsDeniedError`
**Internal imports:** (none)
**Third-party imports:** (none)

### internal/auth/session.go — 119 LOC
**Exports:** `Session`, `SessionStore`, `NewSessionStore`
**Internal imports:** (none)
**Third-party imports:** (none)

## internal/compliance

### internal/compliance/mapper.go — 208 LOC
**Exports:** `FrameworkInfo`, `CategoryMapping`, `TassControl`, `FrameworksFile`, `Load`, `ControlIDs`, `AllControlIDs`, `FrameworkKeys`, `FrameworkName`, `FrameworkAuthority`, `TassControlList`, `TassControlEntry`
**Internal imports:** `pkg/contracts`
**Third-party imports:** `gopkg.in/yaml.v3`

### internal/compliance/pdf.go — 475 LOC
**Exports:** (none — internal rendering functions)
**Internal imports:** (none)
**Third-party imports:** (none)

### internal/compliance/report.go — 699 LOC
**Exports:** `ErrChainBroken`, `Summary`, `ControlRef`, `CapabilityReport`, `ControlMatrixEntry`, `TassControlReport`, `ChainAttestation`, `FrameworkVersion`, `ReportData`, `Report`, `Generator`, `NewGenerator`
**Internal imports:** `internal/audit`, `internal/storage`, `pkg/contracts`
**Third-party imports:** (none)

### internal/compliance/report_test.go — 655 LOC
**Exports:** `TestControlIDs`, `TestFrameworksLoad`, `TestGenerate`, `TestGenerateDeterministic`, `TestGenerateChainBroken`, `TestToJSON`, `TestToPDF`, `TestToMarkdown`, `TestRepoNotFound`, `TestSinceFilter`, `TestComplianceReport_ExcludesBaselineScan`
**Internal imports:** `internal/audit`, `internal/storage`, `pkg/contracts`
**Third-party imports:** (none)

## internal/contract

### internal/contract/contract.go — 388 LOC
**Exports:** `Enforcement`, `LLMWrapper`, `Contract`, `ClassifyWrapperDeps`, `ClassifyLLMCaps`, `ViolationRule`, `RuleForbidden`, `RuleNotInAllowed`, `RuleLimitExceeded`, `Violation`, `Load`, `ViolatedIDs`
**Internal imports:** `pkg/contracts`
**Third-party imports:** `gopkg.in/yaml.v3`

### internal/contract/contract_test.go — 340 LOC
**Exports:** `TestLoad_Valid`, `TestLoad_Empty`, `TestLoad_InvalidYAML`, `TestCheck_NilContract`, `TestCheck_Forbidden_WildcardBlocksAll`, `TestCheck_Forbidden_PatternMatch`, `TestCheck_Forbidden_OtherCategoryUnaffected`, `TestCheck_NotInAllowed_BlocksUnlistedCapability`, `TestCheck_Allowed_ExactMatchPasses`, `TestCheck_Allowed_GlobMatchPasses`, `TestCheck_Allowed_SubstringMatchPasses`, `TestCheck_Allowed_CategoryNotInAllowedIsUnrestricted`, `TestCheck_LimitExceeded`, `TestCheck_LimitNotExceeded`, `TestCheck_EmptyContract_NoViolations`, `TestViolatedIDs_ExcludesLimitViolations`, `TestMatchesAny_ColonSeparatorGlob`, `TestMatchesAny_FullIDGlobWithColon`, `TestMatchesAny_WildcardDepID`
**Internal imports:** `pkg/contracts`
**Third-party imports:** (none)

### internal/contract/llm_test.go — 344 LOC
**Exports:** `TestIsLLMEndpoint_BuiltinDefaults`, `TestIsLLMEndpoint_ContractLLMEgress`, `TestIsLLMEndpoint_GlobPattern`, `TestIsLLMEndpoint_NilContract_FallsBackToDefaults`, `TestIsLLMEndpoint_InternalLLMWrappers_NotChecked`, `TestClassifyLLMCaps_KeepsLLMEndpointCap`, `TestClassifyLLMCaps_DropsNonLLMEndpointCap`, `TestClassifyLLMCaps_DropsCapWithNoEndpoints`, `TestClassifyLLMCaps_KeepsCapIfAnyEndpointIsLLM`, `TestClassifyLLMCaps_PassesThroughNonLLMRuleCaps`, `TestClassifyLLMCaps_ContractExtension`, `TestClassifyLLMCaps_EmptyInput`, `TestClassifyWrapperDeps_ReclassifiesMatchingDepCap`, `TestClassifyWrapperDeps_DoesNotTouchNonMatchingDep`, `TestClassifyWrapperDeps_DoesNotTouchASTCaps`, `TestClassifyWrapperDeps_SkipsAlreadyClassifiedLLMCap`, `TestClassifyWrapperDeps_NilContract_Passthrough`, `TestClassifyWrapperDeps_GlobPatternMatch`, `TestClassifyWrapperDeps_GatewayPopulatesEndpoints`, `TestClassifyWrapperDeps_NoGateway_EmptyEndpoints`
**Internal imports:** `pkg/contracts`
**Third-party imports:** (none)

### internal/contract/merge.go — 122 LOC
**Exports:** `Merge`
**Internal imports:** (none)
**Third-party imports:** (none)

### internal/contract/merge_test.go — 124 LOC
**Exports:** `TestGlobalContractMerge`, `TestGlobalContractMerge_NilGlobal`, `TestGlobalContractMerge_NilLocal`, `TestGlobalContractMerge_BothNil`, `TestGlobalContractMerge_ViolationsRespectMergedLimits`
**Internal imports:** `pkg/contracts`
**Third-party imports:** (none)

---

# Part 3 — github

## internal/github

### internal/github/app.go — 319 LOC
**Exports:** `App`, `Config`, `NewAppWithBase`, `NewApp`, `ConfigFromEnv`, `GenerateJWT`, `GetInstallationToken`, `GetCollaboratorPermission`, `GetRepo`
**Internal imports:** None
**Third-party imports:** `github.com/golang-jwt/jwt/v5`

### internal/github/app_test.go — 248 LOC
**Exports:** `TestNewApp_ValidKey`, `TestNewApp_MissingKey`, `TestNewApp_InvalidPEM`, `TestGenerateJWT`, `TestValidateWebhookSignature_Valid`, `TestValidateWebhookSignature_Tampered`, `TestValidateWebhookSignature_MissingHeader`, `TestValidateWebhookSignature_WrongSecret`, `TestConfigFromEnv`, `TestConfigFromEnv_MissingVars`
**Internal imports:** None
**Third-party imports:** `github.com/golang-jwt/jwt/v5`

### internal/github/checks.go — 180 LOC
**Exports:** `CheckConclusion`, `ConclusionSuccess`, `ConclusionActionRequired`, `ConclusionFailure`, `CreateCheckRun`, `UpdateCheckRun`, `CheckSummary`, `PolicyFailureTitle`, `OperationalFailureTitle`
**Internal imports:** None
**Third-party imports:** `github.com/tass-security/tass/pkg/contracts`

### internal/github/checks_test.go — 94 LOC
**Exports:** `TestCheckSummary_NoCapabilities`, `TestCheckSummary_OneCapability_NotBlocking`, `TestCheckSummary_OneCapability_Blocking`, `TestCheckSummary_ManyCapabilities`, `TestCheckSummary_WithGaps`, `TestPolicyFailureTitle`, `TestOperationalFailureTitle`
**Internal imports:** None
**Third-party imports:** `github.com/tass-security/tass/pkg/contracts`

### internal/github/comments.go — 331 LOC
**Exports:** `CreateOrUpdateComment`, `RenderComment`, `PostComment`
**Internal imports:** `internal/contract`
**Third-party imports:** `github.com/tass-security/tass/pkg/contracts`

### internal/github/comments_test.go — 250 LOC
**Exports:** `TestRenderComment_NoCapabilities`, `TestRenderComment_WithCapabilities`, `TestRenderComment_SingularPlural`, `TestRenderComment_LocationWithLine`, `TestRenderComment_LocationNoLine`, `TestRenderComment_AllCategories`, `TestRenderComment_MarkerIsUnique`, `TestRenderComment_ContractViolationsSection`, `TestRenderComment_MixedViolationsAndReviewable`, `TestRenderComment_CoverageGaps`, `TestRenderComment_NoGapSection_WhenEmpty`
**Internal imports:** `internal/contract`
**Third-party imports:** `github.com/tass-security/tass/pkg/contracts`

### internal/github/commit.go — 51 LOC
**Exports:** `CommitManifest`
**Internal imports:** None
**Third-party imports:** None

### internal/github/events.go — 139 LOC
**Exports:** `PullRequestEvent`, `PullRequest`, `Ref`, `RepoRef`, `Repository`, `InstallationEvent`, `InstallationRepo`, `InstallationPayload`, `Account`, `InstallationRef`, `IssueCommentEvent`, `IssueRef`, `IssueComment`, `CommentUser`, `CheckRunEvent`, `CheckRunPayload`, `CheckRunPR`, `CheckSuiteEvent`, `CheckSuitePayload`
**Internal imports:** None
**Third-party imports:** None

### internal/github/fetch.go — 383 LOC
**Exports:** `FileInfo`, `PRFile`, `FetchChangedFiles`, `FetchFile`, `FetchFileContent`, `FetchDepFiles`, `FetchSourceFiles`, `FetchBaseSourceFiles`
**Internal imports:** None
**Third-party imports:** `github.com/tass-security/tass/pkg/contracts`, `github.com/tass-security/tass/pkg/errs`

### internal/github/fetch_test.go — 284 LOC
**Exports:** `TestBase64DecodeWithNewlines`, `TestKnownDepFilenames`, `TestKnownSourceExts`, `TestPRFileFiltering`, `TestFetchFileContent_Sentinel`, `TestFetchDepFiles_CoverageGap`
**Internal imports:** None
**Third-party imports:** `github.com/tass-security/tass/pkg/errs`

### internal/github/firstrun.go — 526 LOC
**Exports:** `FirstRunResult`, `FirstRunPipeline`, `NewFirstRunPipeline`, `SetupRepo`, `DispatchBaseline`, `CreateBranch`, `CreateSetupPR`
**Internal imports:** `internal/contract`, `internal/scanner`, `internal/storage`
**Third-party imports:** `github.com/tass-security/tass/pkg/contracts`, `github.com/tass-security/tass/pkg/errs`, `github.com/tass-security/tass/pkg/manifest`

### internal/github/github.go — 3 LOC
**Exports:** None
**Internal imports:** None
**Third-party imports:** None

### internal/github/gitops.go — 149 LOC
**Exports:** `MitigationPRRequest`, `MitigationPRResult`, `CreateMitigationPR`
**Internal imports:** None
**Third-party imports:** `github.com/tass-security/tass/pkg/contracts`

### internal/github/handler.go — 389 LOC
**Exports:** `ScanRequest`, `ScanFunc`, `Handler`, `NewHandler`, `WithVerifier`, `WithFirstRun`, `WithSlashCommands`, `ServeHTTP`, `WebhookURL`
**Internal imports:** `internal/storage`
**Third-party imports:** None

### internal/github/handler_test.go — 758 LOC
**Exports:** `TestHandler_RejectsInvalidSignature`, `TestHandler_RejectsNonPost`, `TestHandler_PullRequestOpened`, `TestHandler_PullRequestSynchronize`, `TestHandler_PullRequestClosed_Ignored`, `TestHandler_InstallationCreated`, `TestHandler_UnknownEvent_Accepted`, `TestHandler_CheckRunRerequested`, `TestHandler_CheckRunCreated_Ignored`, `TestHandler_CheckSuiteRequested`
**Internal imports:** `internal/storage`
**Third-party imports:** `github.com/tass-security/tass/pkg/contracts`

### internal/github/install.go — 52 LOC
**Exports:** `detectSoloInstallation`
**Internal imports:** None
**Third-party imports:** None

### internal/github/install_test.go — 55 LOC
**Exports:** `TestDetectSoloInstallation_Single`, `TestDetectSoloInstallation_Team`
**Internal imports:** None
**Third-party imports:** None

### internal/github/pipeline.go — 815 LOC
**Exports:** `Pipeline`, `NewPipeline`, `Run`, `KnownDepFilenames`, `KnownSourceExts`, `ScanFunc`
**Internal imports:** `internal/contract`, `internal/scanner`, `internal/storage`
**Third-party imports:** `github.com/tass-security/tass/pkg/contracts`, `github.com/tass-security/tass/pkg/errs`, `github.com/tass-security/tass/pkg/manifest`

### internal/github/pipeline_conclusion_test.go — 276 LOC
**Exports:** `TestDetermineConclusion_a_NovelNilContract`, `TestDetermineConclusion_b_NovelContractNoViolation`, `TestDetermineConclusion_c_ContractViolation`, `TestDetermineConclusion_d_CoverageThreshold`, `TestDetermineConclusion_d_CoverageThresholdExact`, `TestDetermineConclusion_e_BlockOnNovelCap`, `TestDetermineConclusion_e_BlockOnNovelCap_NoNovelCaps`, `TestDetermineConclusion_f_NilContract`, `TestDetermineConclusion_g_ZeroCaps`, `TestAttestationGuarantee_UnreviewedCapStaysNovel`, `TestBypassPrevention_ViolationsAlwaysBlock`, `TestStaleSHAThreshold_OperationalFailure`, `TestDetermineConclusion_OperationalBeforePolicy`, `TestDetermineConclusion_PolicyBeforeOptIn`, `TestLLMCap_NoFuzzGate_ConcludesSuccess`
**Internal imports:** `internal/contract`
**Third-party imports:** `github.com/tass-security/tass/pkg/contracts`, `github.com/tass-security/tass/pkg/manifest`

### internal/github/rename_test.go — 219 LOC
**Exports:** `TestFetchDepFiles_RenamedFile_FetchesByPreviousFilename`, `TestPipeline_Rename_ZeroNovelCaps`
**Internal imports:** `internal/scanner`
**Third-party imports:** `github.com/tass-security/tass/pkg/contracts`, `github.com/smacker/go-tree-sitter`, `github.com/smacker/go-tree-sitter/golang`

### internal/github/slash_commands.go — 265 LOC
**Exports:** `SlashCommandHandler`, `NewSlashCommandHandler`, `Handle`
**Internal imports:** `internal/auth`, `internal/storage`
**Third-party imports:** `github.com/tass-security/tass/pkg/contracts`

### internal/github/stale_sha_test.go — 190 LOC
**Exports:** `TestFetchBaseSourceFiles_ModifiedFile_404_IsGapStaleSHA`, `TestFetchBaseSourceFiles_AddedFile_404_IsNotStaleSHA`, `TestFetchBaseSourceFiles_MajorityModified_404_AllGapStaleSHA`
**Internal imports:** None
**Third-party imports:** `github.com/tass-security/tass/pkg/contracts`

### internal/github/verifier.go — 620 LOC
**Exports:** `Verifier`, `NewVerifier`, `VerifyResult`, `Decide`, `BuildMergeSnapshot`
**Internal imports:** `internal/audit`, `internal/storage`
**Third-party imports:** `github.com/tass-security/tass/pkg/contracts`, `github.com/tass-security/tass/pkg/manifest`

### internal/github/verifier_snapshot_test.go — 282 LOC
**Exports:** `TestBuildManifestSnapshot_StatusPrecedence`, `TestBuildMergeSnapshot_MixedState`
**Internal imports:** `internal/storage`
**Third-party imports:** `github.com/tass-security/tass/pkg/contracts`

### internal/github/verifier_test.go — 249 LOC
**Exports:** `TestVerifier_SingleConfirm_NotAllDecided`, `TestVerifier_AllConfirmed`, `TestVerifier_MixedDecisions`, `TestVerifier_UnknownScan`, `TestVerifier_UnknownCapabilityID`, `TestVerifier_AlreadyVerifiedScan`, `TestVerifier_DecisionIsPersisted`
**Internal imports:** `internal/storage`
**Third-party imports:** `github.com/tass-security/tass/pkg/contracts`

### internal/github/webhook.go — 41 LOC
**Exports:** `ValidateWebhookSignature`
**Internal imports:** None
**Third-party imports:** None

---

# Part 4 — scanner

## internal/scanner

### internal/scanner/scanner.go — 668 LOC
**Exports:** `ErrObjectNotFound`, `Scanner`, `New` (func), `RulesHash` (method), `ScanBaseCapIDs` (method), `ScanRepo` (method), `ScanDiff` (method), `ScanRemote` (method)
**Internal imports:** `pkg/contracts`, `pkg/errs`, `pkg/tassignore`
**Third-party imports:** (none)

### internal/scanner/scanner_test.go — 253 LOC
**Exports:** `TestScanRepo_OwnRepo`, `TestScanRepo_Layer0Only`, `TestScanDiff_NoChangedFiles`, `TestScanDiff_NewGoMod`, `TestScanDiff_RemovedDepNotReported`, `TestScanDiff_BadBaseRef`
**Internal imports:** `internal/scanner`, `pkg/contracts`
**Third-party imports:** (none)

### internal/scanner/ast.go — 275 LOC
**Exports:** `RuleMeta`, `Rule`, `ASTScanner`, `NewASTScanner` (func), `ScanBytes` (method), `ScanFile` (method)
**Internal imports:** `pkg/contracts`
**Third-party imports:** `github.com/smacker/go-tree-sitter`

### internal/scanner/ast_test.go — 340 LOC
**Exports:** `TestASTScanner_HTTPClientDetected`, `TestASTScanner_MultipleHTTPMethods`, `TestASTScanner_NoHTTPCalls`, `TestASTDeduplication`, `TestASTScanner_SameMethodTwiceMergesLocations`, `TestASTScanner_ThreeSameMethodMergesLocations`, `TestASTScanner_UnknownLanguage`, `TestASTScanner_EnclosingFuncContext`, `TestASTScanner_TopLevelLogsFuncContext`
**Internal imports:** `internal/scanner`, `pkg/contracts`
**Third-party imports:** `github.com/smacker/go-tree-sitter`, `github.com/smacker/go-tree-sitter/golang`

### internal/scanner/rules.go — 288 LOC
**Exports:** `LoadRulesResult`, `LoadRules` (func), `NewASTScannerFromDir` (func), `NewASTScannerFromFS` (func)
**Internal imports:** (none)
**Third-party imports:** `github.com/smacker/go-tree-sitter`, `gopkg.in/yaml.v3`

### internal/scanner/rules_test.go — 700 LOC
**Exports:** `TestLoadRules_LoadsAll`, `TestLoadRules_MetaValid`, `TestLoadRules_MissingDir`, `TestRules_Go_DatabaseSQL`, `TestRules_Go_DatabaseSQL_NoBroadMatch`, `TestRules_Go_ExecCommand`, `TestRules_Go_OSFile`, `TestRules_Go_NetListen`, `TestRules_Go_CleanFile`, `TestRules_Python_Requests`, `TestRules_Python_Sqlite3`, `TestRules_Python_OpenFile`, `TestRules_Python_CleanFile`, `TestRules_JavaScript_Fetch`, `TestRules_JavaScript_FS`, `TestRules_JavaScript_HTTPServer`, `TestRules_JavaScript_CleanFile`, `TestRules_Python_Boto3`, `TestRules_Python_Boto3_NoBroadMatch`, `TestRules_Python_StrandsAgent_ImportFrom`, `TestRules_Python_StrandsAgent_QualifiedCall`, `TestRules_Python_StrandsAgent_NoFalsePositive`, `TestRules_Python_StrandsAgent_MultiAgent`, `TestRules_Python_FastMCP`, `TestRules_Python_OpenTelemetry`
**Internal imports:** `internal/scanner`, `pkg/contracts`
**Third-party imports:** `github.com/smacker/go-tree-sitter`

### internal/scanner/depdiff.go — 65 LOC
**Exports:** `DiffDependencies` (func)
**Internal imports:** `pkg/contracts`
**Third-party imports:** (none)

### internal/scanner/depdiff_test.go — 163 LOC
**Exports:** `TestDiffDependencies_StandardDiff`, `TestDiffDependencies_NilBase`, `TestDiffDependencies_NilPR`, `TestDiffDependencies_BothNil`, `TestDiffDependencies_Idempotent`, `TestDiffDependencies_SortedOutput`
**Internal imports:** `internal/scanner`, `pkg/contracts`
**Third-party imports:** (none)

### internal/scanner/depparser.go — 33 LOC
**Exports:** `DepParser`, `ParseFile` (func)
**Internal imports:** `pkg/contracts`
**Third-party imports:** (none)

### internal/scanner/registry.go — 11 LOC
**Exports:** `DefaultRegistry` (var)
**Internal imports:** (none)
**Third-party imports:** (none)

### internal/scanner/grammars.go — 24 LOC
**Exports:** (none — internal helper function)
**Internal imports:** (none)
**Third-party imports:** `github.com/smacker/go-tree-sitter`, `github.com/smacker/go-tree-sitter/golang`, `github.com/smacker/go-tree-sitter/javascript`, `github.com/smacker/go-tree-sitter/python`

### internal/scanner/package_json.go — 74 LOC
**Exports:** `PackageJSONParser` (type), `FilePattern` (method), `ParseBytes` (method)
**Internal imports:** `pkg/contracts`
**Third-party imports:** (none)

### internal/scanner/package_json_test.go — 163 LOC
**Exports:** `TestPackageJSONParser_FilePattern`, `TestPackageJSONParser_ProductionDeps`, `TestPackageJSONParser_DevDeps`, `TestPackageJSONParser_BothDepTypes`, `TestPackageJSONParser_Empty`, `TestPackageJSONParser_InvalidJSON`, `TestPackageJSONParser_IDFormat`, `TestPackageJSONParser_DiffIntegration`
**Internal imports:** `internal/scanner`, `pkg/contracts`
**Third-party imports:** (none)

### internal/scanner/gomod.go — 89 LOC
**Exports:** `GoModParser` (type), `FilePattern` (method), `ParseBytes` (method)
**Internal imports:** `pkg/contracts`
**Third-party imports:** `golang.org/x/mod/modfile`

### internal/scanner/gomod_test.go — 249 LOC
**Exports:** `TestGoModParser_FilePattern`, `TestGoModParser_BasicRequire`, `TestIndirectDependency`, `TestGoModParser_ReplaceDirective`, `TestGoModParser_ExcludeDirective`, `TestGoModParser_EmptyRequire`, `TestGoModParser_InvalidContent`, `TestGoModParser_IDsDeterministic`, `TestParseFile_OwnGoMod`
**Internal imports:** `internal/scanner`, `pkg/contracts`
**Third-party imports:** (none)

### internal/scanner/requirements_txt.go — 128 LOC
**Exports:** `RequirementsTxtParser` (type), `FilePattern` (method), `ParseBytes` (method)
**Internal imports:** `pkg/contracts`
**Third-party imports:** (none)

### internal/scanner/requirements_txt_test.go — 160 LOC
**Exports:** `TestRequirementsTxtParser_FilePattern`, `TestRequirementsTxtParser_Basic`, `TestRequirementsTxtParser_PEP503Normalization`, `TestRequirementsTxtParser_SkipsDirectives`, `TestRequirementsTxtParser_SkipsURLs`, `TestRequirementsTxtParser_Empty`, `TestRequirementsTxtParser_DiffIntegration`
**Internal imports:** `internal/scanner`, `pkg/contracts`
**Third-party imports:** (none)

### internal/scanner/package_lock.go — 70 LOC
**Exports:** `PackageLockParser` (type), `FilePattern` (method), `ParseBytes` (method)
**Internal imports:** `pkg/contracts`
**Third-party imports:** (none)

### internal/scanner/package_lock_test.go — 197 LOC
**Exports:** `TestPackageLockParser_FilePattern`, `TestPackageLockParser_Basic`, `TestPackageLockParser_ScopedPackage`, `TestPackageLockParser_NestedDep`, `TestPackageLockParser_SkipsRootEntry`, `TestPackageLockParser_Empty`, `TestPackageLockParser_RawEvidence`
**Internal imports:** `internal/scanner`, `pkg/contracts`
**Third-party imports:** (none)

### internal/scanner/poetry_lock.go — 65 LOC
**Exports:** `PoetryLockParser` (type), `FilePattern` (method), `ParseBytes` (method)
**Internal imports:** `pkg/contracts`
**Third-party imports:** (none)

### internal/scanner/poetry_lock_test.go — 146 LOC
**Exports:** `TestPoetryLockParser_FilePattern`, `TestPoetryLockParser_Basic`, `TestPoetryLockParser_NormalizesLowercase`, `TestPoetryLockParser_Empty`, `TestPoetryLockParser_RawEvidence`
**Internal imports:** `internal/scanner`, `pkg/contracts`
**Third-party imports:** (none)

### internal/scanner/ap1_test.go — 279 LOC
**Exports:** `TestScanRemote_AP1_PreExistingCapNotNovel`, `TestScanRemote_AP1_AddedCapIsNovel`, `TestScanRemote_AP1_NewFile_AllCapsNovel`, `TestScanRemote_AP1_NilBaseEntry_AllCapsNovel`, `TestScanRemote_AP1_PartialOverlap`, `TestScanRemote_AP1_PartialCache`, `TestScanRemote_AP1_CacheOverrideTakesPrecedence`
**Internal imports:** `internal/scanner`, `pkg/contracts`
**Third-party imports:** (none)

### internal/scanner/remote_test.go — 223 LOC
**Exports:** `TestScanRemote_LayerZero_NewDep`, `TestScanRemote_LayerZero_NewFile`, `TestScanRemote_NoChangedDepFiles_NoCapabilities`, `TestScanRemote_MultipleDeps_Deduplicated`, `TestScanRemote_LocationSet`, `TestScanRemote_CrossFileLocationMerge`
**Internal imports:** `internal/scanner`, `pkg/contracts`
**Third-party imports:** (none)

### internal/scanner/gitshow_test.go — 177 LOC
**Exports:** `TestGitShowFile`, `TestValidateRef`
**Internal imports:** `internal/scanner`, `pkg/errs`
**Third-party imports:** (none)

### internal/scanner/llm_endpoint_test.go — 157 LOC
**Exports:** `TestLLMHTTPRule_PopulatesEndpoints`, `TestLLMHTTPRule_MultipleURLsMergedIntoOneEndpointsList`, `TestLLMHTTPRule_NoDuplicateEndpoints`, `TestLLMHTTPRule_NoEndpointCaptureRuleUnaffected`
**Internal imports:** `internal/scanner`, `pkg/contracts`
**Third-party imports:** `github.com/smacker/go-tree-sitter`, `github.com/smacker/go-tree-sitter/golang`

### internal/scanner/crs_acceptance_test.go — 164 LOC
**Exports:** `TestCRS_RevertedPresent_UnchangedCap_TouchedFile`, `TestCRS_AllHeadCaps_PopulatedEvenWithNoDiff`
**Internal imports:** `internal/scanner`, `pkg/contracts`
**Third-party imports:** (none)

### internal/scanner/lockfile_transition_test.go — 191 LOC
**Exports:** `TestLockfileTransition_PresentToPresent_SubtractsBase`, `TestLockfileTransition_GoIndirectDepsAtReducedConfidence`, `TestLockfileTransition_CrossEcosystem_NoJSLockfile`, `TestLockfileTransition_OneGapPerEcosystem`
**Internal imports:** `internal/scanner`, `pkg/contracts`
**Third-party imports:** (none)

---

# Part 5 — server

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

---

# Part 6 — storage, mitigation, notifications, policy

## internal/storage

### internal/storage/storage.go — 3640 LOC
**Exports:** `Store`, `OnboardingState`, `Installation`, `Repository`, `ScanStatus`, `ScanResult`, `VerificationDecision`, `DeveloperStats`, `CategoryStats`, `RepoStats`, `RecentScan`, `ManifestSnapshot`, `AuditEventKind`, `AuditEntry`, `AuditEvent`, `AuditChainRow`, `RepoStatSummary`, `InstallationStats`, `ConfirmedCapabilityFilter`, `ConfirmedCapability`, `CapabilityDecisionRow`, `CRSRow`, `CapabilityMeta`, `CRSSeedEntry`, `ReconciliationRun`, `ReconciliationFinding`, `UnanalyzedEndpointState`, `UnanalyzedDisposition`, `CapabilityLocation`, `IngestRun`, `ExternalFinding`, `ExternalFindingDisposition`, `UnreviewedRepoSummary`, `UnreviewedAggregate`, `SQLiteStore`, `StatusPending`, `StatusVerified`, `StatusExpired`, `AuditKindDecision`, `AuditKindManifest`, `Open`, `Close`, `DB`, `DropSeedData`, `UpsertInstallation`, `GetInstallation`, `GetInstallationByLogin`, `SetInstallationMeta`, `GetInstallationSoloMode`, `UpsertRepository`, `GetRepository`, `GetRepositoryByFullName`, `FindRepoByName`, `ListRepositoriesByInstallation`, `UpdateManifestSHA`, `SaveScan`, `SaveBaselineScan`, `GetScan`, `GetScansByRepo`, `UpdateScanStatus`, `SaveDecision`, `GetDecisionsByScan`, `GetStats`, `GetStatsByInstallation`, `GetRecentScans`, `GetRepoStatsByInstallation`, `GetBaselineStatusByInstallation`, `GetUnreviewedMergedCountByInstallation`, `GetUnanalyzedReachCountByInstallation`, `SaveManifestSnapshot`, `GetAuditTrail`, `GetManifestHistory`, `SaveAuditEvent`, `GetAuditEvents`, `GetLastAuditHash`, `GetAuditChainRows`, `GetConfirmedCapabilities`, `ListRepoNamesForInstallation`, `GetReviewCoverage`, `GetRubberStampRisk`, `GetManifestVersion`, `GetDecisionHistory`, `GetReviewCoverageForInstallation`, `GetRubberStampRiskForInstallation`, `GetDecisionHistoryForInstallation`, `SetFirstScanAt`, `SetColdStartNudgeSentAt`, `GetOnboardingState`, `CountPendingScans`, `GetBaseCapCache`, `PutBaseCapCache`, `PruneBaseCapCache`, `GetCapabilityByID`, `PopulateCRS`, `GetCRSByCaps`, `GetRevertedPresentCaps`, `GetUnreviewed`, `UpdateScanMerged`, `GetKnownCapIDs`, `CRSSeedingNeeded`, `SeedCRSInit`, `UpsertCapabilityMetadata`, `GetCapabilityMetadata`, `MarkEvidenceLapsed`, `GetMergedDecisionsByRepo`, `SaveCoverageGaps`, `GetCoverageGapsByLatestMergedScan`, `GetBaselineCoverageGaps`, `SaveScanCapabilityIDs`, `GetUnreviewedMergedCapIDs`, `GetRepoFirstScan`, `SaveReconciliationRun`, `SaveReconciliationFindings`, `GetLatestReconciliationRun`, `GetReconciliationFindings`, `UpsertUnanalyzedEndpointState`, `GetUnanalyzedEndpointState`, `UpdateUnanalyzedEndpointDisposedAnchor`, `AppendUnanalyzedDisposition`, `GetLatestUnanalyzedDisposition`, `GetUnanalyzedDispositions`, `ResetBaseline`, `ClaimBaseline`, `BumpBaselineProgress`, `SweepStaleBaselines`, `GetBaselineStatus`, `FinalizeBaseline`, `GetCapabilityLocations`, `SaveIngestRun`, `SaveExternalFindings`, `GetExternalFindings`, `AppendExternalFindingDisposition`, `GetLatestExternalFindingDisposition`
**Internal imports:** (none)
**Third-party imports:** `github.com/tass-security/tass/pkg/contracts`, `github.com/tass-security/tass/pkg/errs`, `modernc.org/sqlite`

### internal/storage/storage_test.go — 658 LOC
**Exports:** `TestWALMode`, `TestInstallationRoundTrip`, `TestInstallationUpsert`, `TestGetInstallationNotFound`, `TestRepositoryRoundTrip`, `TestGetRepositoryByFullName`, `TestListRepositoriesByInstallation`, `TestScanRoundTrip`, `TestScanStatusUpdate`, `TestSaveScan_DuplicateErrors`, `TestSaveBaselineScan_ReInitNoOp`, `TestGetScansByRepo`, `TestDecisionRoundTrip`, `TestStatsScoping`, `TestUnanalyzedDispositions_AppendOnly`, `TestCRSSeedingNeeded_BaselineFlipsBranch`
**Internal imports:** (none)
**Third-party imports:** (none)

### internal/storage/crs_test.go — 203 LOC
**Exports:** `TestPopulateCRS_FirstSeenNotOverwritten`, `TestPopulateCRS_BackfillRow_LastSeenSourceFlips`, `TestGetCRSByCaps_ReturnsRows`
**Internal imports:** (none)
**Third-party imports:** (none)

### internal/storage/known_caps_test.go — 303 LOC
**Exports:** `TestCRSSeedingNeeded_NewRepo`, `TestCRSSeedingNeeded_PriorScansNoInitRows`, `TestCRSSeedingNeeded_DecisionsExistButNoInitRows`, `TestCRSSeedingNeeded_AfterSeeding`, `TestGetKnownCapIDs_InitRow`, `TestGetKnownCapIDs_MergedDecision`, `TestGetKnownCapIDs_AbandonedDecision`, `TestGetKnownCapIDs_RevertedDecisionFromMergedPR`, `TestGetKnownCapIDs_AllThree`
**Internal imports:** (none)
**Third-party imports:** (none)

### internal/storage/baseline_concurrency_test.go — 288 LOC
**Exports:** `TestClaimBaseline_FirstWinsSecondLoses`, `TestClaimBaseline_Race`, `TestSweepStaleBaselines_RestartsStale`, `TestSweepStaleBaselines_DoesNotRestartLive`, `TestFinalizeBaseline_FlipsToComplete`
**Internal imports:** (none)
**Third-party imports:** (none)

### internal/storage/baseline_reader_test.go — 186 LOC
**Exports:** `TestGetScansByRepo_BaselineScanVisible`, `TestGetStats_ExcludesBaselineScan`, `TestCountPendingScans_ExcludesBaselineScan`, `TestGetUnreviewed_BaselineInProgressBucket`, `TestGetBaselineCoverageGaps_EmptyDuringBaseline`, `TestGetKnownCapIDs_EmptyDuringBaseline`
**Internal imports:** (none)
**Third-party imports:** (none)

## internal/mitigation

### internal/mitigation/forcap.go — 68 LOC
**Exports:** `ForCap`
**Internal imports:** `github.com/tass-security/tass/internal/storage`
**Third-party imports:** `github.com/tass-security/tass/pkg/contracts`, `github.com/tass-security/tass/pkg/errs`

### internal/mitigation/fuzz_stub.go — 277 LOC
**Exports:** `FuzzStubContext`, `GenerateFuzzStub`, `ValidateFuzzStub`
**Internal imports:** (none)
**Third-party imports:** `github.com/tass-security/tass/pkg/contracts`

### internal/mitigation/generator.go — 387 LOC
**Exports:** `MitigationContext`, `MitigationData`, `GenerateMitigationData`, `GenerateMitigation`, `GenerateMitigationFromCap`, `GenerateMitigationDataFromCap`, `MarkdownFromData`
**Internal imports:** `github.com/tass-security/tass/internal/contract`
**Third-party imports:** `github.com/tass-security/tass/pkg/contracts`

### internal/mitigation/prompts.go — 95 LOC
**Exports:** `GenerateRevertPrompt`
**Internal imports:** (none)
**Third-party imports:** `github.com/tass-security/tass/pkg/contracts`

### internal/mitigation/templates.go — 187 LOC
**Exports:** (none)
**Internal imports:** (none)
**Third-party imports:** (none)

### internal/mitigation/forcap_internal_test.go — 106 LOC
**Exports:** `TestCapFromMeta_LocationOrderIndependent`, `TestCapFromMeta_CrossScanSnippetIdentical`, `TestCapFromMeta_SingleLocation_Unchanged`, `TestCapFromMeta_NoLocations_ZeroLocation`
**Internal imports:** (none)
**Third-party imports:** (none)

### internal/mitigation/fuzz_stub_test.go — 121 LOC
**Exports:** `TestGenerateFuzzStub_HTTPHandler`, `TestGenerateFuzzStub_DatabaseOp`, `TestGenerateFuzzStub_ExternalAPI`, `TestGenerateFuzzStub_NonFuzzCategory`, `TestCapToFuncName`, `TestPackageFromFile`
**Internal imports:** (none)
**Third-party imports:** (none)

### internal/mitigation/generator_test.go — 513 LOC
**Exports:** `TestGenerateMitigation_NetworkAccess_ContainsNetworkPolicy`, `TestGenerateMitigation_NetworkAccess_ContainsCapabilityIDInAnnotation`, `TestGenerateMitigation_NetworkAccess_SlugInResourceName`, `TestGenerateMitigation_NetworkAccess_MarkdownFenceIsYAML`, `TestGenerateMitigation_NetworkAccess_ContainsWarningFooter`, `TestGenerateMitigation_ExternalAPI_ContainsIAMPolicy`, `TestGenerateMitigation_ExternalAPI_MarkdownFenceIsJSON`, `TestGenerateMitigation_ExternalAPI_SidContainsSlug`, `TestGenerateMitigation_ExternalAPI_ContainsMetadataTable`, `TestGenerateMitigation_DatabaseOp_ContainsSQLGrant`, `TestGenerateMitigation_DatabaseOp_MarkdownFenceIsSQL`, `TestGenerateMitigation_DatabaseOp_ContainsCapabilityInfo`, `TestGenerateMitigation_DatabaseOp_NeverGrantsDelete`, `TestGenerateMitigation_FileSystem_ContainsReadOnlyFS`, `TestGenerateMitigation_FileSystem_MarkdownFenceIsYAML`, `TestGenerateMitigation_FileSystem_ContainsEmptyDirVolume`, `TestGenerateMitigation_FileSystem_ContainsCapabilityNameInComment`, `TestGenerateMitigation_Privilege_ContainsDropAllCaps`, `TestGenerateMitigation_Privilege_MarkdownFenceIsYAML`, `TestGenerateMitigation_Privilege_ContainsSuggestedNetBindService`
**Internal imports:** (none)
**Third-party imports:** (none)

### internal/mitigation/generator_golden_test.go — 95 LOC
**Exports:** `TestGenerateMitigations_ViolationGolden`
**Internal imports:** (none)
**Third-party imports:** (none)

## internal/notifications

### internal/notifications/cold_start.go — 71 LOC
**Exports:** `SMTPConfig`, `SMTPConfigFromEnv`, `Configured`, `SendColdStartNudge`
**Internal imports:** (none)
**Third-party imports:** (none)

## internal/policy

### internal/policy/k8s.go — 117 LOC
**Exports:** `PolicyOpts`, `GenerateNetworkPolicy`
**Internal imports:** (none)
**Third-party imports:** `github.com/tass-security/tass/pkg/contracts`, `github.com/tass-security/tass/pkg/manifest`

### internal/policy/iam.go — 126 LOC
**Exports:** `GenerateIAMPolicy`
**Internal imports:** (none)
**Third-party imports:** `github.com/tass-security/tass/pkg/contracts`, `github.com/tass-security/tass/pkg/manifest`

### internal/policy/k8s_test.go — 111 LOC
**Exports:** `TestGenerateNetworkPolicy_WithNetworkCaps`, `TestGenerateNetworkPolicy_EmptyManifest`, `TestGenerateNetworkPolicy_DefaultNamespace`, `TestGenerateNetworkPolicy_DeduplicatesCaps`
**Internal imports:** (none)
**Third-party imports:** (none)

### internal/policy/iam_test.go — 85 LOC
**Exports:** `TestGenerateIAMPolicy_WithBotoCaps`, `TestGenerateIAMPolicy_NoAWSCaps`, `TestGenerateIAMPolicy_EmptyManifest`
**Internal imports:** (none)
**Third-party imports:** (none)

---

# Part 7 — runtime, ingest, ui, pkg

## internal/runtime

### internal/runtime/diff.go — 187 LOC
**Exports:** `Diff`, `DiffConfig`, `DiffReport`, `MatchedEndpoint`, `ObservedEndpoint`
**Internal imports:** `github.com/tass-security/tass/internal/runtime/parsers`, `github.com/tass-security/tass/pkg/manifest`

### internal/runtime/dns.go — 73 LOC
**Exports:** `DNSResolver`, `MapResolver`, `NewDNSResolver`, `NewMapResolver`, `Resolver`

### internal/runtime/manifest.go — 211 LOC
**Exports:** `ExtractNetworkEndpoints`, `HasUndeclaredWrapperCaps`, `LooksLikeEndpoint`, `ManifestEndpoint`, `MatchesManifest`
**Internal imports:** `github.com/tass-security/tass/pkg/contracts`, `github.com/tass-security/tass/pkg/manifest`

### internal/runtime/reconcile.go — 329 LOC
**Exports:** `ComputeKnownSetSHA`, `DispositionExpired`, `ReconcileConfig`, `ReconcileResult`, `ReconcileWithStore`
**Internal imports:** `github.com/tass-security/tass/internal/runtime/parsers`, `github.com/tass-security/tass/internal/storage`, `github.com/tass-security/tass/pkg/manifest`

### internal/runtime/reconcile_test.go — 535 LOC
**Exports:** `TestComputeKnownSetSHA_Deterministic`, `TestDispositionExpired_BenignSuppressesUntilKnownSetChanges`, `TestDispositionExpired_FalsePositiveSkipsCodeChangeAxis`, `TestDispositionExpired_NilDispositionAlwaysFires`, `TestDispositionExpired_SlowRamp`, `TestReconcile_BaselineGuard_BlocksWhenPending`, `TestReconcile_DNSFailed_ClusterKey`, `TestReconcile_MatchConfidence_ExplicitBeatsScraped`, `TestReconcile_NoWrapper_StillUnanalyzed`, `TestReconcile_PreT9Cap_ScrapedFallback_NoFalseFlood`, `TestReconcile_UnanalyzedReach_FiresWhenNoCapMatch`, `TestReconcile_WrapperGatewayDeclared_MatchesExplicit`, `TestReconcile_WrapperGatewayUndeclared_Downgrades`, `TestReconcile_WrapperUndeclared_DoesNotUpsertEndpointState`
**Internal imports:** `github.com/tass-security/tass/internal/runtime`, `github.com/tass-security/tass/internal/runtime/parsers`, `github.com/tass-security/tass/internal/storage`, `github.com/tass-security/tass/pkg/contracts`, `github.com/tass-security/tass/pkg/manifest`

### internal/runtime/report.go — 83 LOC
**Exports:** `FormatJSON`, `FormatText`

### internal/runtime/runtime_test.go — 314 LOC
**Exports:** `TestDiff_NoDrift`, `TestDiff_SinceFilter`, `TestDiff_WithDrift`, `TestExtractNetworkEndpoints`, `TestExtractNetworkEndpoints_LLMCapNoGateway_NotExtracted`, `TestExtractNetworkEndpoints_LLMCapWithGateway`, `TestFormatJSON_Parseable`, `TestFormatText_ContainsSections`, `TestHasUndeclaredWrapperCaps`, `TestLooksLikeEndpoint_NumericPrefixHosts`, `TestVPCFlowParse_BasicFields`, `TestVPCFlowParse_Deduplication`
**Internal imports:** `github.com/tass-security/tass/internal/runtime`, `github.com/tass-security/tass/internal/runtime/parsers`, `github.com/tass-security/tass/pkg/contracts`, `github.com/tass-security/tass/pkg/manifest`

## internal/runtime/parsers

### internal/runtime/parsers/vpcflow.go — 182 LOC
**Exports:** `ParseVPCFlow`, `Record`

## internal/ingest

### internal/ingest/ingest.go — 145 LOC
**Exports:** `Config`, `Ingest`, `IngestStore`, `Result`
**Internal imports:** `github.com/tass-security/tass/internal/storage`

### internal/ingest/ingest_test.go — 294 LOC
**Exports:** `TestIngest_DuplicateSHA_IsIdempotent`, `TestIngest_Matched_ExactJoin`, `TestIngest_Matched_ProximityJoin`, `TestIngest_NoHint_EmptyFile_NeverInflatesUnmatched`, `TestIngest_PP2_NoHintAndUnmatched_CountedSeparately`, `TestIngest_Unmatched_LocationButNoCapMatch`, `TestIngest_UnrecognizedVersion_Aborts`, `TestJoin_ProximityTieBreak_NearestWins`, `TestJoin_ProximityTrueTie_Abstains`
**Internal imports:** `github.com/tass-security/tass/internal/ingest`, `github.com/tass-security/tass/internal/ingest/claudesecurity`, `github.com/tass-security/tass/internal/storage`, `github.com/tass-security/tass/pkg/errs`

### internal/ingest/join.go — 117 LOC
**Exports:** `DefaultProximity`, `JoinFinding`, `JoinResult`
**Internal imports:** `github.com/tass-security/tass/internal/storage`

### internal/ingest/source.go — 44 LOC
**Exports:** `FindingSource`, `LocationHint`, `RawFinding`

## internal/ingest/claudesecurity

### internal/ingest/claudesecurity/adapter.go — 122 LOC
**Exports:** `Adapter`, `ErrUnrecognizedVersion`, `New`
**Internal imports:** `github.com/tass-security/tass/internal/ingest`

### internal/ingest/claudesecurity/adapter_test.go — 103 LOC
**Exports:** `TestAdapter_AbsentVersion_TreatedAsV1`, `TestAdapter_EmptyFile_NoLocationHints`, `TestAdapter_FileNormalization`, `TestAdapter_ParseV1_BasicFinding`, `TestAdapter_UnrecognizedVersion_HardError`
**Internal imports:** `github.com/tass-security/tass/internal/ingest/claudesecurity`

## internal/ui

### internal/ui/handlers.go — 1302 LOC
**Exports:** `ApiGraphHandler`, `AuditPageHandler`, `DashboardHandler`, `DocsHandler`, `GraphMitigationHandler`, `GraphPageHandler`, `IndexHandler`, `NewApiGraphHandler`, `NewAuditPageHandler`, `NewDashboardHandler`, `NewDocsHandler`, `NewGraphMitigationHandler`, `NewGraphPageHandler`, `NewIndexHandler`, `NewPendingListHandler`, `NewRepoDashboardHandler`, `NewSetupHandler`, `NewUIVerifyHandler`, `NewVerifyPageHandler`, `PendingListHandler`, `RepoDashboardHandler`, `SetupHandler`, `StaticHandler`, `UIVerifyHandler`, `VerifyPageHandler`
**Internal imports:** `github.com/tass-security/tass/internal/auth`, `github.com/tass-security/tass/internal/contract`, `github.com/tass-security/tass/internal/github`, `github.com/tass-security/tass/internal/mitigation`, `github.com/tass-security/tass/internal/policy`, `github.com/tass-security/tass/internal/storage`, `github.com/tass-security/tass/internal/ui/templates`, `github.com/tass-security/tass/pkg/contracts`, `github.com/tass-security/tass/pkg/manifest`
**Third-party imports:** `github.com/a-h/templ`

### internal/ui/graph_test.go — 796 LOC
**Exports:** `TestApiGraph_CategoryFilter_JSON`, `TestApiGraph_JSON`, `TestApiGraph_Pagination_JSON`, `TestApiGraph_RequiresAuth`, `TestGraphMitigation_HideRestoresButton`, `TestGraphMitigation_RequiresAuth`, `TestGraphMitigation_ShowCard`, `TestGraphMitigation_ShowCard_Database`, `TestGraphMitigation_ShowCard_GenericCategory`, `TestGraphMitigation_ShowCard_Privilege`, `TestGraphPage_BlastRadiusEmpty`, `TestGraphPage_BlastRadiusView`, `TestGraphPage_CSVExport`, `TestGraphPage_CategoryFilter`, `TestGraphPage_EmptyResults`, `TestGraphPage_FullLoad`, `TestGraphPage_HTMXFilterSwap`, `TestGraphPage_InfiniteScroll_Append`, `TestGraphPage_InfiniteScroll_Cursor`, `TestGraphPage_RepoFilter`, `TestGraphPage_SearchFilter`, `TestGraphPage_SortByCapabilityDesc`, `TestGraphPage_SortByCategory`, `TestGraphPage_SortByRepo`, `TestGraphPage_UnauthenticatedRedirects`
**Internal imports:** `github.com/tass-security/tass/internal/auth`, `github.com/tass-security/tass/internal/storage`, `github.com/tass-security/tass/internal/ui`, `github.com/tass-security/tass/pkg/contracts`

### internal/ui/landing_test.go — 94 LOC
**Exports:** `TestSmartLanding_Solo`, `TestSmartLanding_Team`
**Internal imports:** `github.com/tass-security/tass/internal/auth`, `github.com/tass-security/tass/internal/storage`, `github.com/tass-security/tass/internal/ui`

### internal/ui/ui.go — 3 LOC

## internal/ui/templates

### internal/ui/templates/audit_templ.go — 1275 LOC
**Exports:** `Audit`, `AuditContent`, `AuditDecisionDetail`, `AuditDecisionRows`, `AuditPageData`
**Internal imports:** `github.com/tass-security/tass/internal/storage`
**Third-party imports:** `github.com/a-h/templ`

### internal/ui/templates/blast_radius.go — 317 LOC
**Exports:** `BREdge`, `BRNode`, `BlastRadiusGraph`, `BuildBlastRadius`, `MitRowID`
**Internal imports:** `github.com/tass-security/tass/internal/storage`

### internal/ui/templates/compliance_templ.go — 1369 LOC
**Exports:** `CompliancePage`, `CompliancePageData`
**Internal imports:** `github.com/tass-security/tass/internal/compliance`
**Third-party imports:** `github.com/a-h/templ`

### internal/ui/templates/dashboard_templ.go — 1433 LOC
**Exports:** `Dashboard`, `DashboardData`, `RepoDashboard`, `RepoStatRow`
**Internal imports:** `github.com/tass-security/tass/internal/storage`
**Third-party imports:** `github.com/a-h/templ`

### internal/ui/templates/docs_templ.go — 76 LOC
**Exports:** `Docs`, `DocsPageData`
**Third-party imports:** `github.com/a-h/templ`

### internal/ui/templates/graph_templ.go — 2113 LOC
**Exports:** `BlastRadiusView`, `Graph`, `GraphMitigationButton`, `GraphMitigationCard`, `GraphPageData`, `GraphRowsBatch`, `GraphTable`
**Internal imports:** `github.com/tass-security/tass/internal/contract`, `github.com/tass-security/tass/internal/mitigation`, `github.com/tass-security/tass/internal/storage`, `github.com/tass-security/tass/pkg/contracts`
**Third-party imports:** `github.com/a-h/templ`

### internal/ui/templates/index_templ.go — 59 LOC
**Exports:** `Index`
**Third-party imports:** `github.com/a-h/templ`

### internal/ui/templates/layout_templ.go — 296 LOC
**Exports:** `NavData`, `Page`
**Third-party imports:** `github.com/a-h/templ`

### internal/ui/templates/mitigation_templ.go — 326 LOC
**Exports:** `MitigationPRCreated`, `MitigationPRError`, `MitigationPage`, `MitigationPageData`
**Internal imports:** `github.com/tass-security/tass/pkg/contracts`
**Third-party imports:** `github.com/a-h/templ`

### internal/ui/templates/setup_templ.go — 266 LOC
**Exports:** `ErrorPage`, `NoManifest`, `Setup`, `SetupRepo`
**Third-party imports:** `github.com/a-h/templ`

### internal/ui/templates/simulation_templ.go — 252 LOC
**Exports:** `SimulationPage`, `SimulationPageData`, `SimulationStreamPartial`
**Internal imports:** `github.com/tass-security/tass/pkg/contracts`
**Third-party imports:** `github.com/a-h/templ`

### internal/ui/templates/verify_templ.go — 967 LOC
**Exports:** `CapabilityCard`, `CapabilityCardFragment`, `CategoryBadge`, `PendingListPage`, `PendingListPageData`, `ProgressBar`, `SuccessBanner`, `Verify`, `VerifyPageData`
**Internal imports:** `github.com/tass-security/tass/internal/storage`, `github.com/tass-security/tass/pkg/contracts`
**Third-party imports:** `github.com/a-h/templ`

## pkg/contracts

### pkg/contracts/contracts.go — 137 LOC
**Exports:** `CapCategory`, `Capability`, `CapabilitySet`, `CodeLocation`, `CoverageGap`, `DetectionLayer`, `GapKind`, `VerificationDecision`, `VerificationReceipt`

### pkg/contracts/contracts_test.go — 158 LOC
**Exports:** `TestAllCategoriesAndLayers`, `TestCapabilityRoundTripJSON`, `TestCapabilityRoundTripYAML`, `TestCapabilitySetRoundTripJSON`, `TestVerificationReceiptRoundTripJSON`
**Internal imports:** `github.com/tass-security/tass/pkg/contracts`
**Third-party imports:** `gopkg.in/yaml.v3`

## pkg/errs

### pkg/errs/errs.go — 18 LOC
**Exports:** `ErrCapabilityNotFound`, `ErrDuplicateIngestSHA`, `ErrObjectNotFound`

## pkg/manifest

### pkg/manifest/manifest.go — 160 LOC
**Exports:** `Diff`, `FromCapabilitySet`, `Load`, `LoadBytes`, `Manifest`, `ManifestEntry`, `Marshal`, `Save`
**Internal imports:** `github.com/tass-security/tass/pkg/contracts`
**Third-party imports:** `gopkg.in/yaml.v3`

### pkg/manifest/manifest_test.go — 252 LOC
**Exports:** `TestDiff`, `TestDiffAllKnown`, `TestDiffEmptyManifest`, `TestFromCapabilitySet`, `TestLoadBytes`, `TestMarshalHasHeader`, `TestRoundTrip`, `TestSaveAndLoadFile`
**Internal imports:** `github.com/tass-security/tass/pkg/contracts`, `github.com/tass-security/tass/pkg/manifest`

## pkg/tassignore

### pkg/tassignore/tassignore.go — 186 LOC
**Exports:** `Load`, `LoadBytes`, `Matcher`

### pkg/tassignore/tassignore_test.go — 127 LOC
**Exports:** `TestBasicGlob`, `TestCommentsAndBlankLines`, `TestDirectoryPattern`, `TestDoubleStarGlob`, `TestLoadBytes`, `TestNegationPattern`, `TestNoIgnoreFile`, `TestUnderscoreTestFiles`
**Internal imports:** `github.com/tass-security/tass/pkg/tassignore`


---

# Cross-cutting lists

## (a) Files / packages that nothing else imports

Go imports at package granularity, so this is reported both at package level (authoritative) and at file level (heuristic).

### Packages with zero external importers

Grepped `"github.com/tass-security/tass/<pkg>"` across the tree, excluding self-references:

| Package | Notes |
|---|---|
| `cmd/tass` | Expected — `main` package. Entry point. |
| `e2e` | Expected — test-only package (runs the compiled binary). |

Every other internal/pkg package has ≥1 external importer. Importer counts (sanity):

```
 6  internal/audit
12  internal/auth
 5  internal/compliance
14  internal/contract
14  internal/github
 3  internal/ingest
 3  internal/ingest/claudesecurity
 8  internal/mitigation
 1  internal/notifications
 5  internal/policy
 5  internal/runtime
 7  internal/runtime/parsers
22  internal/scanner
 8  internal/server
54  internal/storage
 3  internal/ui
 3  internal/ui/templates
85  pkg/contracts
14  pkg/errs
23  pkg/manifest
 2  pkg/tassignore
```

### File-level candidates (heuristic — likely unreferenced from outside their own file)

Package-level analysis doesn't catch dead symbols inside a live package. Flag candidates by name/size:

- `internal/auth/auth.go` (3 LOC) — package stub with no exports.
- `internal/github/github.go` (3 LOC) — package stub with no exports.
- `internal/ui/ui.go` (3 LOC) — package stub with no exports.
- `internal/scanner/grammars.go` (24 LOC) — no exported symbols; internal helper only.
- `internal/scanner/registry.go` (11 LOC) — exports one `DefaultRegistry` var; verify usage sites.
- `internal/mitigation/templates.go` (187 LOC) — no exported symbols; possibly used only via package-local calls.
- `internal/compliance/pdf.go` (475 LOC) — no exported symbols; verify it's still wired from `report.go`.
- `cmd/tass/fuzz_stub.go` (59 LOC) — CLI subcommand; unclear if still wired from `main.go`.
- Templ-generated files (`internal/ui/templates/*_templ.go`) — imported only by `internal/ui/handlers.go`; if any handler is removed, the corresponding `_templ.go` becomes orphaned.

A proper dead-code sweep should use `staticcheck -unused` or `go-unused` — heuristic list above is not authoritative.

---

## (b) Files with no test coverage

Two buckets, ordered by severity.

### Bucket 1 — package contains NO `*_test.go` at all (31 files)

```
cmd/tass/compliance_cmd.go
cmd/tass/export_cbom.go
cmd/tass/fuzz_stub.go
cmd/tass/ingest.go
cmd/tass/init.go
cmd/tass/main.go
cmd/tass/mitigate.go
cmd/tass/policy.go
cmd/tass/reconcile.go
cmd/tass/runtime.go
cmd/tass/scan.go
cmd/tass/scanner_builder.go
cmd/tass/seed.go
cmd/tass/serve.go
cmd/tass/spec.go
embedrules.go
internal/notifications/cold_start.go
internal/runtime/parsers/vpcflow.go
internal/ui/templates/audit_templ.go
internal/ui/templates/blast_radius.go
internal/ui/templates/compliance_templ.go
internal/ui/templates/dashboard_templ.go
internal/ui/templates/docs_templ.go
internal/ui/templates/graph_templ.go
internal/ui/templates/index_templ.go
internal/ui/templates/layout_templ.go
internal/ui/templates/mitigation_templ.go
internal/ui/templates/setup_templ.go
internal/ui/templates/simulation_templ.go
internal/ui/templates/verify_templ.go
pkg/errs/errs.go
```

Notes: `cmd/tass/*.go` files are mostly thin CLI shells — behaviour tested via `e2e/*_test.go` running the compiled binary. Templ-generated files intentionally have no direct tests; coverage lives in `internal/ui/graph_test.go`, `internal/ui/landing_test.go`, and various server-side handler tests that render them.

### Bucket 2 — package has tests but no matching `<basename>_test.go` (42 files, weaker signal)

```
internal/audit/log.go
internal/auth/auth.go
internal/auth/middleware.go
internal/auth/oauth.go
internal/auth/session.go
internal/compliance/mapper.go
internal/compliance/pdf.go
internal/github/commit.go
internal/github/events.go
internal/github/firstrun.go
internal/github/github.go
internal/github/gitops.go
internal/github/pipeline.go
internal/github/slash_commands.go
internal/github/webhook.go
internal/ingest/join.go
internal/ingest/source.go
internal/mitigation/forcap.go
internal/mitigation/prompts.go
internal/mitigation/templates.go
internal/runtime/diff.go
internal/runtime/dns.go
internal/runtime/manifest.go
internal/runtime/report.go
internal/scanner/depparser.go
internal/scanner/grammars.go
internal/scanner/registry.go
internal/server/audit_adapter.go
internal/server/audit_handler.go
internal/server/audit.go
internal/server/compliance.go
internal/server/import.go
internal/server/middleware.go
internal/server/mitigation.go
internal/server/policy.go
internal/server/ratelimit.go
internal/server/runtime_verify.go
internal/server/server.go
internal/server/stats.go
internal/server/unreviewed.go
internal/ui/handlers.go
internal/ui/ui.go
```

Some are covered indirectly (e.g., `internal/github/pipeline.go` is exercised by `pipeline_conclusion_test.go`, `handler_test.go`, `rename_test.go`). Others — notably `internal/server/audit.go`, `audit_handler.go`, `audit_adapter.go`, `compliance.go`, `import.go`, `mitigation.go`, `policy.go`, `stats.go`, `unreviewed.go`, `runtime_verify.go`, and `internal/github/commit.go`, `firstrun.go`, `gitops.go`, `slash_commands.go`, `webhook.go` — appear to lack any direct handler-level coverage.

---

## (c) Files whose names suggest duplicated responsibility

### Within a single package

| Package | Files | Concern |
|---|---|---|
| `internal/server` | `audit.go`, `audit_handler.go`, `audit_adapter.go` | Three audit-related files; overlap between the plain `audit.go` handlers and `audit_handler.go` should be verified. |
| `internal/github` | `commit.go` (51 LOC), `gitops.go` (149 LOC) | Both do git-side write operations against GitHub. Consider consolidating. |
| `internal/github` | `github.go` (3 LOC stub), `app.go` (319 LOC) | `github.go` is an empty package stub next to the real entry file. |
| `internal/auth` | `auth.go` (3 LOC stub), `session.go`, `middleware.go`, `oauth.go`, `rbac.go` | `auth.go` stub is dead weight. |
| `internal/ui` | `ui.go` (3 LOC stub), `handlers.go` (1302 LOC) | `ui.go` stub is dead weight. |
| `internal/mitigation` | `generator.go`, `prompts.go`, `templates.go`, `forcap.go` | Four thematically overlapping files — worth asking whether `prompts.go` + `templates.go` could fold into `generator.go`. |
| `internal/scanner` | `depparser.go` (interface), `depdiff.go`, plus ecosystem parsers (`gomod.go`, `package_json.go`, `package_lock.go`, `poetry_lock.go`, `requirements_txt.go`) | Fine as-is (per-ecosystem pattern), but the naming of `depparser.go` vs. `depdiff.go` is easy to confuse. |

### Same base name across packages (may or may not be intentional)

| Base name | Locations |
|---|---|
| `fuzz_stub.go` | `cmd/tass/fuzz_stub.go`, `internal/mitigation/fuzz_stub.go`, `internal/mitigation/fuzz_stub_test.go`, `internal/server/fuzz_stub.go`, `internal/server/fuzz_stub_test.go` |
| `reconcile.go` | `cmd/tass/reconcile.go`, `internal/runtime/reconcile.go`, `internal/server/reconcile.go` |
| `mitigate*/mitigation.go` | `cmd/tass/mitigate.go`, `internal/server/mitigation.go`, `internal/mitigation/generator.go` |
| `compliance*.go` | `cmd/tass/compliance_cmd.go`, `internal/compliance/report.go`, `internal/server/compliance.go` |
| `policy.go` | `cmd/tass/policy.go`, `internal/policy/{iam,k8s}.go`, `internal/server/policy.go` |
| `ingest.go` | `cmd/tass/ingest.go`, `internal/ingest/ingest.go`, `internal/ingest/claudesecurity/adapter.go` |
| `runtime.go` | `cmd/tass/runtime.go`, `internal/runtime/*` |
| `verify*/verifier.go` | `internal/server/verify.go`, `internal/server/runtime_verify.go`, `internal/github/verifier.go` |
| `manifest.go` | `pkg/manifest/manifest.go`, `internal/runtime/manifest.go` |
| `contract*/contracts.go` | `pkg/contracts/contracts.go`, `internal/contract/contract.go`, `internal/contract/merge.go` |
| `handler.go` / `handlers.go` | `internal/github/handler.go`, `internal/ui/handlers.go`, and every `*Handler` in `internal/server/*.go` |
| `middleware.go` | `internal/auth/middleware.go`, `internal/server/middleware.go` |

The CLI/handler/pkg triads (`compliance`, `mitigation`, `policy`, `reconcile`, `verify`, `runtime`, `ingest`) reflect a consistent CLI → HTTP → pkg fan-out and are likely intentional. The singular/plural pair `pkg/contracts` vs `internal/contract` is the most likely to cause reader confusion.
