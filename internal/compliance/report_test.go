package compliance_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/tass-security/tass/internal/audit"
	"github.com/tass-security/tass/internal/compliance"
	"github.com/tass-security/tass/internal/storage"
	"github.com/tass-security/tass/pkg/contracts"
)

// --- TestControlIDs: verify mapping for every category ---

func TestControlIDs(t *testing.T) {
	cases := []struct {
		cat      contracts.CapCategory
		fw       string
		wantSome bool
	}{
		{contracts.CatNetworkAccess, "soc2", true},
		{contracts.CatNetworkAccess, "iso27001", true},
		{contracts.CatNetworkAccess, "nist80053", true},
		{contracts.CatExternalDep, "soc2", true},
		{contracts.CatDatabaseOp, "nist80053", true},
		{contracts.CatFileSystem, "iso27001", true},
		{contracts.CatPrivilege, "soc2", true},
		{contracts.CatExternalAPI, "nist80053", true},
	}
	for _, tc := range cases {
		ids := compliance.ControlIDs(tc.cat, tc.fw)
		if tc.wantSome && len(ids) == 0 {
			t.Errorf("ControlIDs(%s, %s) = empty, want non-empty", tc.cat, tc.fw)
		}
		// IDs must be non-empty strings.
		for _, id := range ids {
			if id == "" {
				t.Errorf("ControlIDs(%s, %s) contains empty ID", tc.cat, tc.fw)
			}
		}
	}
}

// --- TestFrameworksLoad: YAML parses without panic ---

func TestFrameworksLoad(t *testing.T) {
	f := compliance.Load()
	if len(f.Frameworks) == 0 {
		t.Fatal("Load(): no frameworks parsed")
	}
	if f.Frameworks["soc2"].Name == "" {
		t.Error("soc2 framework name is empty")
	}
	if len(f.CityMappings) == 0 {
		t.Fatal("Load(): no city_mappings parsed")
	}
	if len(f.TassControls) == 0 {
		t.Fatal("Load(): no tass_product_controls parsed")
	}
}

// --- TestGenerate: basic report generation ---

func TestGenerate(t *testing.T) {
	store := newTestStore()
	gen := compliance.NewGenerator(store, "test")

	report, err := gen.Generate(context.Background(), "owner/repo", "soc2", nil)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if report.Data.Repo != "owner/repo" {
		t.Errorf("Repo = %q, want %q", report.Data.Repo, "owner/repo")
	}
	if report.ReportHash == "" {
		t.Error("ReportHash is empty")
	}
	if report.Data.Summary.TotalCapabilities == 0 {
		t.Error("expected non-zero capabilities")
	}
	// At least one control ID should be mapped.
	if len(report.Data.ControlMatrix) == 0 {
		t.Error("control matrix is empty")
	}
}

// --- TestGenerateDeterministic: same input → same hash ---

func TestGenerateDeterministic(t *testing.T) {
	store := newTestStore()
	gen := compliance.NewGenerator(store, "test")

	r1, err := gen.Generate(context.Background(), "owner/repo", "soc2", nil)
	if err != nil {
		t.Fatal(err)
	}
	r2, err := gen.Generate(context.Background(), "owner/repo", "soc2", nil)
	if err != nil {
		t.Fatal(err)
	}
	if r1.ReportHash != r2.ReportHash {
		t.Errorf("hash not deterministic: %s vs %s", r1.ReportHash, r2.ReportHash)
	}
}

// --- TestGenerateChainBroken: broken chain returns ErrChainBroken ---

func TestGenerateChainBroken(t *testing.T) {
	store := newTestStore()
	store.brokenChain = true
	gen := compliance.NewGenerator(store, "test")

	report, err := gen.Generate(context.Background(), "owner/repo", "soc2", nil)
	if !errors.Is(err, compliance.ErrChainBroken) {
		t.Fatalf("expected ErrChainBroken, got: %v", err)
	}
	// Report is still returned with chain attestation showing failure.
	if report == nil {
		t.Fatal("report should not be nil even when chain broken")
	}
	if report.Data.ChainAttestation.OK {
		t.Error("ChainAttestation.OK should be false when chain broken")
	}
	// Markdown must prominently indicate failure.
	md := report.ToMarkdown()
	if !containsAny(md, "AUDIT CHAIN INTEGRITY FAILURE", "BROKEN") {
		t.Error("Markdown does not prominently flag broken chain")
	}
}

// --- TestToJSON: output is valid parseable JSON ---

func TestToJSON(t *testing.T) {
	store := newTestStore()
	gen := compliance.NewGenerator(store, "test")

	report, _ := gen.Generate(context.Background(), "owner/repo", "all", nil)
	b, err := report.ToJSON()
	if err != nil {
		t.Fatalf("ToJSON: %v", err)
	}
	var v interface{}
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatalf("JSON output is not valid: %v\noutput: %s", err, b[:min(200, len(b))])
	}
}

// --- TestToPDF: produces non-empty PDF under 500KB ---

func TestToPDF(t *testing.T) {
	store := newTestStore()
	gen := compliance.NewGenerator(store, "test")

	report, _ := gen.Generate(context.Background(), "owner/repo", "nist80053", nil)
	pdf, err := report.ToPDF()
	if err != nil {
		t.Fatalf("ToPDF: %v", err)
	}
	if len(pdf) == 0 {
		t.Fatal("PDF is empty")
	}
	if len(pdf) > 500*1024 {
		t.Errorf("PDF size %d bytes exceeds 500KB limit", len(pdf))
	}
	// Must start with PDF magic bytes.
	if string(pdf[:7]) != "%PDF-1." {
		t.Errorf("PDF magic bytes wrong: %q", pdf[:7])
	}
}

// --- TestToMarkdown: contains required sections ---

func TestToMarkdown(t *testing.T) {
	store := newTestStore()
	gen := compliance.NewGenerator(store, "test")

	report, _ := gen.Generate(context.Background(), "owner/repo", "iso27001", nil)
	md := report.ToMarkdown()

	required := []string{
		"Executive Summary",
		"Detected Capabilities",
		"Control Coverage Matrix",
		"Residual Risk",
		"TASS Product Controls",
		"Audit Chain Attestation",
		"Framework Versions",
		report.ReportHash,
	}
	for _, want := range required {
		if !containsAny(md, want) {
			t.Errorf("Markdown missing expected content: %q", want)
		}
	}
}

// --- TestRepoNotFound ---

func TestRepoNotFound(t *testing.T) {
	store := newTestStore()
	gen := compliance.NewGenerator(store, "test")

	_, err := gen.Generate(context.Background(), "owner/no-such-repo", "soc2", nil)
	if err == nil {
		t.Fatal("expected error for unknown repo")
	}
}

// --- TestSinceFilter ---

func TestSinceFilter(t *testing.T) {
	store := newTestStore()
	gen := compliance.NewGenerator(store, "test")

	// Use a future time to filter out all scans.
	future := time.Now().Add(24 * time.Hour)
	report, err := gen.Generate(context.Background(), "owner/repo", "soc2", &future)
	if err != nil {
		t.Fatalf("Generate with since filter: %v", err)
	}
	if report.Data.Summary.TotalScans != 0 {
		t.Errorf("since filter: expected 0 scans, got %d", report.Data.Summary.TotalScans)
	}
}

// TestComplianceReport_ExcludesBaselineScan verifies that the compliance report
// generator filters out scan_kind='baseline' rows and only counts PR scans (UU-3).
// A baseline scan injected alongside a PR scan must not inflate TotalScans or
// generate evidence entries for the compliance framework.
func TestComplianceReport_ExcludesBaselineScan(t *testing.T) {
	store := newTestStore()

	// Replace the seeded scans with: one PR scan + one baseline scan.
	store.scans[1] = []storage.ScanResult{
		{
			ID: "scan-pr-1", RepoID: 1, PRNumber: 1,
			CommitSHA: "sha-pr", ScannedAt: time.Now().UTC(),
			Status:   storage.StatusPending,
			ScanKind: "pr",
			Capabilities: []contracts.Capability{
				{ID: "cap-net-1", Name: "CapNet", Category: contracts.CatNetworkAccess,
					Source: contracts.LayerAST, Confidence: 0.9},
			},
			NovelCount: 1,
		},
		{
			ID: "scan-baseline-1", RepoID: 1, PRNumber: 0,
			CommitSHA: "sha-base", ScannedAt: time.Now().UTC(),
			Status:   storage.StatusPending,
			ScanKind: "baseline",
			Capabilities: []contracts.Capability{
				{ID: "cap-priv-1", Name: "CapPriv", Category: contracts.CatPrivilege,
					Source: contracts.LayerAST, Confidence: 0.8},
			},
			NovelCount: 5, // must not be counted
		},
	}
	store.decisions["scan-pr-1"] = []storage.VerificationDecision{
		{ID: "d1", ScanID: "scan-pr-1", CapabilityID: "cap-net-1",
			Decision: contracts.DecisionConfirm, DecidedBy: "alice",
			DecidedAt: time.Now().UTC()},
	}

	gen := compliance.NewGenerator(store, "test")
	report, err := gen.Generate(context.Background(), "owner/repo", "soc2", nil)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}

	if report.Data.Summary.TotalScans != 1 {
		t.Errorf("TotalScans: want 1 (PR only), got %d (baseline must be excluded)", report.Data.Summary.TotalScans)
	}
	// The baseline's NovelCount (5) must not appear in TotalCapabilities.
	if report.Data.Summary.TotalCapabilities < 1 || report.Data.Summary.TotalCapabilities > 1 {
		t.Errorf("TotalCapabilities: want 1 (PR scan cap only), got %d", report.Data.Summary.TotalCapabilities)
	}
}

// --- helpers ---

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if len(sub) > 0 {
			for i := 0; i <= len(s)-len(sub); i++ {
				if s[i:i+len(sub)] == sub {
					return true
				}
			}
		}
	}
	return false
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// --- testStore: in-memory Store for tests ---

type testStore struct {
	repos       map[string]*storage.Repository
	scans       map[int64][]storage.ScanResult
	decisions   map[string][]storage.VerificationDecision
	chainRows   []storage.AuditChainRow
	brokenChain bool
}

func newTestStore() *testStore {
	ts := &testStore{
		repos:     map[string]*storage.Repository{},
		scans:     map[int64][]storage.ScanResult{},
		decisions: map[string][]storage.VerificationDecision{},
	}

	// Seed a repository.
	ts.repos["owner/repo"] = &storage.Repository{
		ID:             1,
		InstallationID: 10,
		FullName:       "owner/repo",
		DefaultBranch:  "main",
	}

	// Seed 5 scans each with one capability from a different category.
	categories := []contracts.CapCategory{
		contracts.CatNetworkAccess,
		contracts.CatExternalDep,
		contracts.CatDatabaseOp,
		contracts.CatFileSystem,
		contracts.CatPrivilege,
	}
	for i, cat := range categories {
		scanID := fmt.Sprintf("scan-%d", i)
		cap := contracts.Capability{
			ID:       fmt.Sprintf("cap-%d", i),
			Name:     fmt.Sprintf("Test capability %d", i),
			Category: cat,
			Source:   contracts.LayerAST,
		}
		ts.scans[1] = append(ts.scans[1], storage.ScanResult{
			ID:         scanID,
			RepoID:     1,
			ScannedAt:  time.Now().Add(-time.Duration(i) * time.Hour),
			Capabilities: []contracts.Capability{cap},
			NovelCount: 1,
			Status:     storage.StatusVerified,
		})
		// Mark all as confirmed.
		ts.decisions[scanID] = []storage.VerificationDecision{{
			ScanID:       scanID,
			CapabilityID: cap.ID,
			Decision:     contracts.DecisionConfirm,
			DecidedBy:    "alice",
			DecidedAt:    time.Now(),
		}}
	}

	// Build a valid hash chain with 3 events.
	prevHash := ""
	for i := 0; i < 3; i++ {
		row := storage.AuditChainRow{
			ID:       fmt.Sprintf("evt-%d", i),
			Ts:       time.Now().Add(-time.Duration(i) * time.Minute).UTC().Format(time.RFC3339Nano),
			TenantID: 10,
			Action:   "capability_confirmed",
			PrevHash: prevHash,
		}
		input := audit.HashInput{
			ID:       row.ID,
			Ts:       row.Ts,
			TenantID: row.TenantID,
			Action:   row.Action,
			PrevHash: prevHash,
		}
		h, _ := audit.ComputeHash(prevHash, input)
		row.Hash = h
		prevHash = h
		ts.chainRows = append(ts.chainRows, row)
	}

	return ts
}

// Store interface implementation.

func (s *testStore) FindRepoByName(_ context.Context, name string) (*storage.Repository, error) {
	r, ok := s.repos[name]
	if !ok {
		return nil, nil
	}
	return r, nil
}
func (s *testStore) GetScansByRepo(_ context.Context, repoID int64, limit int) ([]storage.ScanResult, error) {
	scans := s.scans[repoID]
	if len(scans) > limit {
		scans = scans[:limit]
	}
	return scans, nil
}
func (s *testStore) GetDecisionsByScan(_ context.Context, scanID string) ([]storage.VerificationDecision, error) {
	return s.decisions[scanID], nil
}
func (s *testStore) GetAuditChainRows(_ context.Context, _ int64) ([]storage.AuditChainRow, error) {
	if s.brokenChain {
		// Return rows with wrong hashes to simulate tampering.
		rows := make([]storage.AuditChainRow, len(s.chainRows))
		copy(rows, s.chainRows)
		if len(rows) > 0 {
			rows[0].Hash = "deadbeef"
		}
		return rows, nil
	}
	return s.chainRows, nil
}

// Unused Store methods — no-op stubs satisfying the interface.
func (s *testStore) UpsertInstallation(_ context.Context, _ storage.Installation) error { return nil }
func (s *testStore) GetInstallation(_ context.Context, _ int64) (*storage.Installation, error) {
	return nil, nil
}
func (s *testStore) GetInstallationByLogin(_ context.Context, _ string) (*storage.Installation, error) {
	return nil, nil
}
func (s *testStore) UpsertRepository(_ context.Context, _ storage.Repository) error { return nil }
func (s *testStore) GetRepository(_ context.Context, _ int64) (*storage.Repository, error) {
	return nil, nil
}
func (s *testStore) GetRepositoryByFullName(_ context.Context, _ int64, _ string) (*storage.Repository, error) {
	return nil, nil
}
func (s *testStore) ListRepositoriesByInstallation(_ context.Context, _ int64) ([]storage.Repository, error) {
	return nil, nil
}
func (s *testStore) UpdateManifestSHA(_ context.Context, _ int64, _ string) error { return nil }
func (s *testStore) SaveScan(_ context.Context, _ storage.ScanResult) error        { return nil }
func (s *testStore) GetScan(_ context.Context, _ string) (*storage.ScanResult, error) {
	return nil, nil
}
func (s *testStore) UpdateScanStatus(_ context.Context, _ string, _ storage.ScanStatus) error {
	return nil
}
func (s *testStore) SaveDecision(_ context.Context, _ storage.VerificationDecision) error {
	return nil
}
func (s *testStore) GetStats(_ context.Context, _ int64) (*storage.RepoStats, error) {
	return nil, nil
}
func (s *testStore) GetStatsByInstallation(_ context.Context, _ int64) (*storage.InstallationStats, error) {
	return nil, nil
}
func (s *testStore) GetRecentScans(_ context.Context, _ int64, _ int) ([]storage.RecentScan, error) {
	return nil, nil
}
func (s *testStore) GetRepoStatsByInstallation(_ context.Context, _ int64) ([]storage.RepoStatSummary, error) {
	return nil, nil
}
func (s *testStore) SaveManifestSnapshot(_ context.Context, _ storage.ManifestSnapshot) error {
	return nil
}
func (s *testStore) GetAuditTrail(_ context.Context, _ int64, _, _ time.Time) ([]storage.AuditEntry, error) {
	return nil, nil
}
func (s *testStore) GetManifestHistory(_ context.Context, _ int64, _ int) ([]storage.ManifestSnapshot, error) {
	return nil, nil
}
func (s *testStore) SaveAuditEvent(_ context.Context, _ storage.AuditEvent) error { return nil }
func (s *testStore) GetAuditEvents(_ context.Context, _ int64, _ string, _, _ int) ([]storage.AuditEvent, error) {
	return nil, nil
}
func (s *testStore) GetLastAuditHash(_ context.Context, _ int64) (string, error) { return "", nil }
func (s *testStore) GetConfirmedCapabilities(_ context.Context, _ int64, _ storage.ConfirmedCapabilityFilter) ([]storage.ConfirmedCapability, error) {
	return nil, nil
}
func (s *testStore) ListRepoNamesForInstallation(_ context.Context, _ int64) ([]string, error) {
	return nil, nil
}
func (s *testStore) SetInstallationMeta(_ context.Context, _ int64, _ bool, _ time.Time) error {
	return nil
}
func (s *testStore) GetInstallationSoloMode(_ context.Context, _ int64) (bool, error) {
	return false, nil
}
func (s *testStore) GetReviewCoverage(_ context.Context, _ int64) (int, int, error) {
	return 0, 0, nil
}
func (s *testStore) GetRubberStampRisk(_ context.Context, _ int64) (float64, error) {
	return 0, nil
}
func (s *testStore) GetManifestVersion(_ context.Context, _ int64) (int, string, time.Time, error) {
	return 0, "", time.Time{}, nil
}
func (s *testStore) GetDecisionHistory(_ context.Context, _ int64, _, _, _ string, _ int, _ time.Time, _ string) ([]storage.CapabilityDecisionRow, bool, error) {
	return nil, false, nil
}
func (s *testStore) GetReviewCoverageForInstallation(_ context.Context, _ int64) (int, int, error) {
	return 0, 0, nil
}
func (s *testStore) GetRubberStampRiskForInstallation(_ context.Context, _ int64) (float64, error) {
	return 0, nil
}
func (s *testStore) GetDecisionHistoryForInstallation(_ context.Context, _ int64, _, _, _ string, _ int, _ time.Time, _ string) ([]storage.CapabilityDecisionRow, bool, error) {
	return nil, false, nil
}
func (s *testStore) SetFirstScanAt(_ context.Context, _ int64, _ time.Time) error { return nil }
func (s *testStore) SetColdStartNudgeSentAt(_ context.Context, _ int64, _ time.Time) error {
	return nil
}
func (s *testStore) GetOnboardingState(_ context.Context, _ int64) (storage.OnboardingState, error) {
	return storage.OnboardingState{}, nil
}
func (s *testStore) CountPendingScans(_ context.Context, _ int64) int { return 0 }
func (s *testStore) GetBaseCapCache(_ context.Context, _ int64, _, _, _ string) ([]string, bool) {
	return nil, false
}
func (s *testStore) PutBaseCapCache(_ context.Context, _ int64, _, _, _ string, _ []string) error {
	return nil
}
func (s *testStore) PruneBaseCapCache(_ context.Context, _ time.Duration) error { return nil }
func (s *testStore) GetCapabilityByID(_ context.Context, _ string, _ string) (*contracts.Capability, error) {
	return nil, nil
}
func (s *testStore) PopulateCRS(_ context.Context, _ int64, _ string, _ []contracts.Capability, _ string) error {
	return nil
}
func (s *testStore) GetCRSByCaps(_ context.Context, _ int64, _ []string) (map[string]storage.CRSRow, error) {
	return nil, nil
}
func (s *testStore) GetRevertedPresentCaps(_ context.Context, _ int64) ([]storage.CRSRow, error) {
	return nil, nil
}
func (s *testStore) GetUnreviewed(_ context.Context, _ int64) (*storage.UnreviewedAggregate, error) {
	return &storage.UnreviewedAggregate{}, nil
}
func (s *testStore) UpdateScanMerged(_ context.Context, _ int64, _ int) error { return nil }
func (s *testStore) GetKnownCapIDs(_ context.Context, _ int64) (map[string]struct{}, error) {
	return map[string]struct{}{}, nil
}
func (s *testStore) CRSSeedingNeeded(_ context.Context, _ int64) (bool, bool, error) {
	return false, false, nil
}
func (s *testStore) SeedCRSInit(_ context.Context, _ int64, _ []storage.CRSSeedEntry, _ time.Time) error {
	return nil
}
func (s *testStore) UpsertCapabilityMetadata(_ context.Context, _ int64, _ []contracts.Capability, _ string, _ string) error {
	return nil
}
func (s *testStore) GetCapabilityMetadata(_ context.Context, _ int64, _ []string) (map[string]storage.CapabilityMeta, error) {
	return map[string]storage.CapabilityMeta{}, nil
}
func (s *testStore) GetMergedDecisionsByRepo(_ context.Context, _ int64) (map[string]storage.VerificationDecision, error) {
	return map[string]storage.VerificationDecision{}, nil
}
func (s *testStore) SaveCoverageGaps(_ context.Context, _ string, _ []contracts.CoverageGap) error {
	return nil
}
func (s *testStore) GetCoverageGapsByLatestMergedScan(_ context.Context, _ int64) ([]contracts.CoverageGap, error) {
	return []contracts.CoverageGap{}, nil
}
func (s *testStore) GetBaselineCoverageGaps(_ context.Context, _ int64) ([]contracts.CoverageGap, error) {
	return []contracts.CoverageGap{}, nil
}
func (s *testStore) SaveScanCapabilityIDs(_ context.Context, _ string, _ []contracts.Capability) error {
	return nil
}
func (s *testStore) GetUnreviewedMergedCapIDs(_ context.Context, _ int64) ([]string, error) {
	return nil, nil
}
func (s *testStore) GetRepoFirstScan(_ context.Context, _ int64) (*time.Time, error) {
	return nil, nil
}
func (s *testStore) SaveBaselineScan(_ context.Context, _ storage.ScanResult) error { return nil }

// T-9 reconciliation stubs
func (s *testStore) SaveReconciliationRun(_ context.Context, _ storage.ReconciliationRun) error {
	return nil
}
func (s *testStore) SaveReconciliationFindings(_ context.Context, _ []storage.ReconciliationFinding) error {
	return nil
}
func (s *testStore) GetLatestReconciliationRun(_ context.Context, _ int64) (*storage.ReconciliationRun, error) {
	return nil, nil
}
func (s *testStore) GetReconciliationFindings(_ context.Context, _ string) ([]storage.ReconciliationFinding, error) {
	return nil, nil
}
func (s *testStore) UpsertUnanalyzedEndpointState(_ context.Context, _ storage.UnanalyzedEndpointState) error {
	return nil
}
func (s *testStore) GetUnanalyzedEndpointState(_ context.Context, _ int64, _ string, _ int) (*storage.UnanalyzedEndpointState, error) {
	return nil, nil
}
func (s *testStore) UpdateUnanalyzedEndpointDisposedAnchor(_ context.Context, _ string, _ string, _ int) error {
	return nil
}
func (s *testStore) AppendUnanalyzedDisposition(_ context.Context, _ storage.UnanalyzedDisposition) error {
	return nil
}
func (s *testStore) GetLatestUnanalyzedDisposition(_ context.Context, _ string) (*storage.UnanalyzedDisposition, error) {
	return nil, nil
}
func (s *testStore) GetUnanalyzedDispositions(_ context.Context, _ string) ([]storage.UnanalyzedDisposition, error) {
	return nil, nil
}
func (s *testStore) GetCapabilityLocations(_ context.Context, _ int64) ([]storage.CapabilityLocation, error) {
	return nil, nil
}
func (s *testStore) SaveIngestRun(_ context.Context, _ storage.IngestRun) error { return nil }
func (s *testStore) SaveExternalFindings(_ context.Context, _ []storage.ExternalFinding) error {
	return nil
}
func (s *testStore) GetExternalFindings(_ context.Context, _ string) ([]storage.ExternalFinding, error) {
	return nil, nil
}
func (s *testStore) AppendExternalFindingDisposition(_ context.Context, _ storage.ExternalFindingDisposition) error {
	return nil
}
func (s *testStore) GetLatestExternalFindingDisposition(_ context.Context, _ string) (*storage.ExternalFindingDisposition, error) {
	return nil, nil
}

// T-14b stubs
func (s *testStore) ResetBaseline(_ context.Context, _ int64) error          { return nil }
func (s *testStore) ClaimBaseline(_ context.Context, _ string) (bool, error) { return true, nil }
func (s *testStore) BumpBaselineProgress(_ context.Context, _ string) (bool, error) {
	return true, nil
}
func (s *testStore) SweepStaleBaselines(_ context.Context, _ time.Duration) ([]int64, error) {
	return nil, nil
}
func (s *testStore) GetBaselineStatus(_ context.Context, _ int64) (string, error) {
	return "complete", nil
}
func (s *testStore) GetBaselineStatusByInstallation(_ context.Context, _ int64) (map[int64]string, error) {
	return map[int64]string{}, nil
}
func (s *testStore) GetUnreviewedMergedCountByInstallation(_ context.Context, _ int64) (map[int64]int, error) {
	return map[int64]int{}, nil
}
func (s *testStore) GetUnanalyzedReachCountByInstallation(_ context.Context, _ int64) (map[int64]int, error) {
	return map[int64]int{}, nil
}
func (s *testStore) FinalizeBaseline(_ context.Context, _ string, _ []string, _ []contracts.CoverageGap) error {
	return nil
}
func (s *testStore) MarkEvidenceLapsed(_ context.Context, _ int64, _ string, _ time.Time) error {
	return nil
}

func (s *testStore) Close() error { return nil }
