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
