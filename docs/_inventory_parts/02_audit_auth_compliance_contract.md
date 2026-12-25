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
