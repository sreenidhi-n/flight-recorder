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
