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
