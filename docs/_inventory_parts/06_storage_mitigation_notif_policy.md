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
