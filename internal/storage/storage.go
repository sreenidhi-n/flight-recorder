// Package storage provides the SQLite-backed multi-tenant storage layer.
// Every query is scoped by installation_id or repo_id — never cross-tenant.
package storage

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/tass-security/tass/pkg/contracts"
	"github.com/tass-security/tass/pkg/errs"
	_ "modernc.org/sqlite"
)

// sha256New is an alias so the helper functions below can reference the hash constructor
// without importing it a second time.
var sha256New = sha256.New

//go:embed migrations/*.sql
var migrationsFS embed.FS

// baselineSourcesSQL is the single predicate that identifies CRS rows representing
// pre-existing ("baseline") capabilities — either from firstrun (source='init') or
// from a lockfile-introduction PR (source='lockfile_introduction', EEE-1).
//
// Every new baseline source value must be added here. This constant is the single
// source of truth; all WHERE / NOT IN clauses that distinguish baseline from
// scan-derived caps use it, so no consumer can silently miss a new value.
const baselineSourcesSQL = `(source = 'init' OR source = 'lockfile_introduction')`

// Store is the primary interface for all persistence operations.
// All methods are scoped by installation or repo to enforce tenant isolation.
type Store interface {
	// Installation management
	UpsertInstallation(ctx context.Context, inst Installation) error
	GetInstallation(ctx context.Context, id int64) (*Installation, error)
	GetInstallationByLogin(ctx context.Context, accountLogin string) (*Installation, error)
	SetInstallationMeta(ctx context.Context, installationID int64, soloMode bool, installedAt time.Time) error
	GetInstallationSoloMode(ctx context.Context, installationID int64) (bool, error)

	// Repository management
	UpsertRepository(ctx context.Context, repo Repository) error
	GetRepository(ctx context.Context, id int64) (*Repository, error)
	GetRepositoryByFullName(ctx context.Context, installationID int64, fullName string) (*Repository, error)
	// FindRepoByName looks up a repository by full name without requiring an installation ID.
	// Intended for CLI commands (trusted local DB access) — not for multi-tenant API paths.
	FindRepoByName(ctx context.Context, fullName string) (*Repository, error)
	ListRepositoriesByInstallation(ctx context.Context, installationID int64) ([]Repository, error)
	UpdateManifestSHA(ctx context.Context, repoID int64, sha string) error

	// Scan results
	SaveScan(ctx context.Context, scan ScanResult) error
	// SaveBaselineScan writes the firstrun baseline scan (scan_kind='baseline').
	// Uses INSERT OR IGNORE: a second call for the same repo is a no-op (D-55/KK-2).
	// The caller must follow up with SaveScanCapabilityIDs using the same scan ID.
	SaveBaselineScan(ctx context.Context, scan ScanResult) error
	GetScan(ctx context.Context, id string) (*ScanResult, error)
	GetScansByRepo(ctx context.Context, repoID int64, limit int) ([]ScanResult, error)
	UpdateScanStatus(ctx context.Context, id string, status ScanStatus) error

	// Verification decisions
	SaveDecision(ctx context.Context, d VerificationDecision) error
	GetDecisionsByScan(ctx context.Context, scanID string) ([]VerificationDecision, error)

	// Analytics
	GetStats(ctx context.Context, repoID int64) (*RepoStats, error)
	GetStatsByInstallation(ctx context.Context, installationID int64) (*InstallationStats, error)
	GetRecentScans(ctx context.Context, installationID int64, limit int) ([]RecentScan, error)
	GetRepoStatsByInstallation(ctx context.Context, installationID int64) ([]RepoStatSummary, error)
	// GetBaselineStatusByInstallation returns baseline status per repo for all repos in an installation.
	// Values: "none" / "pending" / "in_progress" / "complete".
	GetBaselineStatusByInstallation(ctx context.Context, installationID int64) (map[int64]string, error)
	// GetUnreviewedMergedCountByInstallation returns unreviewed-merged cap count per repo.
	// A cap is unreviewed_merged if it appeared in a merged PR scan with no decision and is not baselined.
	GetUnreviewedMergedCountByInstallation(ctx context.Context, installationID int64) (map[int64]int, error)
	// GetUnanalyzedReachCountByInstallation returns unanalyzed_reach finding count per repo,
	// drawn from each repo's most recent reconciliation run.
	GetUnanalyzedReachCountByInstallation(ctx context.Context, installationID int64) (map[int64]int, error)

	// Audit trail (legacy — manifest history + verification decisions)
	SaveManifestSnapshot(ctx context.Context, s ManifestSnapshot) error
	GetAuditTrail(ctx context.Context, repoID int64, from, to time.Time) ([]AuditEntry, error)
	GetManifestHistory(ctx context.Context, repoID int64, limit int) ([]ManifestSnapshot, error)

	// Tamper-evident audit events (hash chain, NIST AU-9(3) / AU-10(3))
	SaveAuditEvent(ctx context.Context, evt AuditEvent) error
	GetAuditEvents(ctx context.Context, tenantID int64, repo string, limit int, offset int) ([]AuditEvent, error)
	GetLastAuditHash(ctx context.Context, tenantID int64) (string, error)
	GetAuditChainRows(ctx context.Context, tenantID int64) ([]AuditChainRow, error)

	// Capability graph — cross-repo confirmed capability view
	GetConfirmedCapabilities(ctx context.Context, installationID int64, f ConfirmedCapabilityFilter) ([]ConfirmedCapability, error)
	ListRepoNamesForInstallation(ctx context.Context, installationID int64) ([]string, error)

	// Governance audit queries (used by /audit/:repo page)
	GetReviewCoverage(ctx context.Context, repoID int64) (reviewed, total int, err error)
	GetRubberStampRisk(ctx context.Context, repoID int64) (medianRate float64, err error)
	GetManifestVersion(ctx context.Context, repoID int64) (version int, sha string, updatedAt time.Time, err error)
	GetDecisionHistory(ctx context.Context, repoID int64,
		developerFilter, categoryFilter, decisionFilter string,
		limit int, cursorTime time.Time, cursorID string,
	) (rows []CapabilityDecisionRow, hasMore bool, err error)
	// Installation-scoped variants for the "All repos" audit view.
	GetReviewCoverageForInstallation(ctx context.Context, installationID int64) (reviewed, total int, err error)
	GetRubberStampRiskForInstallation(ctx context.Context, installationID int64) (medianRate float64, err error)
	GetDecisionHistoryForInstallation(ctx context.Context, installationID int64,
		developerFilter, categoryFilter, decisionFilter string,
		limit int, cursorTime time.Time, cursorID string,
	) (rows []CapabilityDecisionRow, hasMore bool, err error)

	// Onboarding state — tracks installation lifecycle timestamps
	SetFirstScanAt(ctx context.Context, installationID int64, t time.Time) error
	SetColdStartNudgeSentAt(ctx context.Context, installationID int64, t time.Time) error
	GetOnboardingState(ctx context.Context, installationID int64) (OnboardingState, error)

	// CountPendingScans returns the number of scans awaiting human review
	// (status=pending, novel_count>0) for an installation. Returns 0 on error.
	CountPendingScans(ctx context.Context, installationID int64) int

	// Base capability ID cache (T-2 / J-1).
	// Key: (repoID, baseSHA, path, rulesHash) — all immutable, no UPDATE path.
	// Value: sorted capability IDs for the file at baseSHA under the given rule set.
	// Returns (ids, true) on hit, (nil, false) on miss.
	GetBaseCapCache(ctx context.Context, repoID int64, baseSHA, path, rulesHash string) ([]string, bool)
	// PutBaseCapCache stores capIDs (may be empty = file has no capabilities).
	// Uses INSERT OR IGNORE — concurrent writes of the same key are harmless.
	// Non-fatal: callers log the error but do not abort.
	PutBaseCapCache(ctx context.Context, repoID int64, baseSHA, path, rulesHash string, capIDs []string) error
	// PruneBaseCapCache deletes entries older than maxAge. Called at startup.
	PruneBaseCapCache(ctx context.Context, maxAge time.Duration) error

	// GetCapabilityByID looks up a single capability by its deterministic ID.
	// at, if non-empty, constrains the search to scan rows with commit_sha = at.
	// When at is empty, the most recent scan row containing the ID is used.
	// Returns (nil, ErrCapabilityNotFound) when no match exists.
	// Query cost: full scan of scan_results × json_each — acceptable at current
	// scale (OQ-10). Do not add an index without measuring first.
	GetCapabilityByID(ctx context.Context, capabilityID string, at string) (*contracts.Capability, error)

	// Capability Review State (T-4b)

	// PopulateCRS upserts capability_review_state from a full head scan.
	// source is 'scan' for pipeline runs, 'init' for firstrun/tass-init, or
	// 'lockfile_introduction' when a lockfile appears for the first time (EEE-1).
	// first_seen_at is set on INSERT only (first-writer-wins).
	// last_seen_at, last_seen_sha, last_seen_source are always updated on conflict.
	PopulateCRS(ctx context.Context, repoID int64, sha string, caps []contracts.Capability, source string) error

	// GetCRSByCaps returns CRS rows for the given capability IDs in a repo.
	// Used by the pipeline to classify novel caps as Group A vs Group B.
	GetCRSByCaps(ctx context.Context, repoID int64, capIDs []string) (map[string]CRSRow, error)

	// GetRevertedPresentCaps returns caps whose manifest status is reverted and
	// whose last_seen_at is after the revert decision. Only caps with
	// last_seen_source != 'backfill' are returned (backfilled last_seen_at is unreliable).
	GetRevertedPresentCaps(ctx context.Context, repoID int64) ([]CRSRow, error)

	// GetUnreviewed returns the unreviewed aggregate for an installation.
	GetUnreviewed(ctx context.Context, installationID int64) (*UnreviewedAggregate, error)

	// T-15: PR merge state and SQLite-derived known set.
	UpdateScanMerged(ctx context.Context, repoID int64, prNumber int) error
	GetKnownCapIDs(ctx context.Context, repoID int64) (map[string]struct{}, error)
	CRSSeedingNeeded(ctx context.Context, repoID int64) (hasScans bool, hasInitRows bool, err error)
	SeedCRSInit(ctx context.Context, repoID int64, entries []CRSSeedEntry, at time.Time) error

	// T-16: capability metadata
	UpsertCapabilityMetadata(ctx context.Context, repoID int64, caps []contracts.Capability, sha string, source string) error
	GetCapabilityMetadata(ctx context.Context, repoID int64, capIDs []string) (map[string]CapabilityMeta, error)
	// MarkEvidenceLapsed sets evidence_lapsed_at for all caps with the given ID prefix.
	// Called when a lockfile is deleted: caps analyzed via that lockfile can no longer
	// be verified present. Non-fatal: callers log and continue.
	MarkEvidenceLapsed(ctx context.Context, repoID int64, capIDPrefix string, at time.Time) error

	// I-8: latest decision per cap from merged PRs (NULL treated as merged per T-15 policy).
	// Returns full VerificationDecision structs (DecidedBy + DecidedAt) for CBOM authorized_by
	// and reverted_present detection. Callers that only need Decision use .Decision field.
	GetMergedDecisionsByRepo(ctx context.Context, repoID int64) (map[string]VerificationDecision, error)

	// T-7: CBOM export (OQ-7 + OQ-14)

	// SaveCoverageGaps persists coverage gaps alongside the scan record.
	// Must be called after SaveScan. Non-fatal if gaps is empty.
	SaveCoverageGaps(ctx context.Context, scanID string, gaps []contracts.CoverageGap) error
	// GetCoverageGapsByLatestMergedScan returns coverage gaps from the most recent
	// PR scan for the repo (scan_kind='pr'). Returns an empty (non-nil) slice when clean.
	// D-52/path-8: baseline scans are excluded; use GetBaselineCoverageGaps for those.
	GetCoverageGapsByLatestMergedScan(ctx context.Context, repoID int64) ([]contracts.CoverageGap, error)
	// GetBaselineCoverageGaps returns coverage gaps from the repo's baseline scan
	// (scan_kind='baseline', firstrun). Used by BuildCBOM to union with PR scan gaps
	// so the firstrun 60-file cap is always disclosed, even after PRs have been merged.
	GetBaselineCoverageGaps(ctx context.Context, repoID int64) ([]contracts.CoverageGap, error)
	// SaveScanCapabilityIDs records which cap IDs appeared in a scan's diff set.
	// Enables GetUnreviewedMergedCapIDs without reading capabilities_json (FF-2).
	SaveScanCapabilityIDs(ctx context.Context, scanID string, caps []contracts.Capability) error
	// GetUnreviewedMergedCapIDs returns cap IDs that appeared in at least one merged
	// scan's diff set but have no decision in any merged scan and are not init-baselined.
	// These are unreviewed_merged caps for the CBOM.
	GetUnreviewedMergedCapIDs(ctx context.Context, repoID int64) ([]string, error)
	// GetRepoFirstScan returns the earliest scanned_at timestamp for the repo, or nil if none.
	GetRepoFirstScan(ctx context.Context, repoID int64) (*time.Time, error)

	// T-9: reconciliation

	// SaveReconciliationRun persists a completed reconciliation run header.
	SaveReconciliationRun(ctx context.Context, run ReconciliationRun) error
	// SaveReconciliationFindings persists all findings for a run in a single transaction.
	SaveReconciliationFindings(ctx context.Context, findings []ReconciliationFinding) error
	// GetLatestReconciliationRun returns the most recent run for a repo, or nil if none.
	GetLatestReconciliationRun(ctx context.Context, repoID int64) (*ReconciliationRun, error)
	// GetReconciliationFindings returns all findings for a run, sorted by finding_type + hostname.
	GetReconciliationFindings(ctx context.Context, runID string) ([]ReconciliationFinding, error)

	// UpsertUnanalyzedEndpointState upserts stable endpoint state for an unanalyzed_reach endpoint.
	// Sets first_seen_at on INSERT; updates last_seen_at and last_seen_run on conflict.
	UpsertUnanalyzedEndpointState(ctx context.Context, state UnanalyzedEndpointState) error
	// GetUnanalyzedEndpointState returns the state row for a (repoID, IP, port) triple,
	// or nil if this endpoint has never been seen before.
	GetUnanalyzedEndpointState(ctx context.Context, repoID int64, ip string, port int) (*UnanalyzedEndpointState, error)
	// UpdateUnanalyzedEndpointDisposedAnchor updates the disposed_known_set_sha and
	// disposed_hit_count columns after a disposition is recorded (MM-1 / NN-1).
	UpdateUnanalyzedEndpointDisposedAnchor(ctx context.Context, stateID string, knownSetSHA string, hitCount int) error
	// AppendUnanalyzedDisposition appends one disposition record (append-only, MM-3 / D-36).
	// The caller must also call UpdateUnanalyzedEndpointDisposedAnchor after recording.
	AppendUnanalyzedDisposition(ctx context.Context, d UnanalyzedDisposition) error
	// GetLatestUnanalyzedDisposition returns the most recent disposition for an endpoint state,
	// or nil if no disposition has been recorded yet.
	GetLatestUnanalyzedDisposition(ctx context.Context, endpointStateID string) (*UnanalyzedDisposition, error)
	// GetUnanalyzedDispositions returns all dispositions for an endpoint state, newest first.
	GetUnanalyzedDispositions(ctx context.Context, endpointStateID string) ([]UnanalyzedDisposition, error)

	// T-14b: async baseline lifecycle

	// ResetBaseline clears a repo's baseline scan row and its CRS init rows.
	// Called on re-install and on sweep-triggered restart. Idempotent (no-op if nothing exists).
	ResetBaseline(ctx context.Context, repoID int64) error

	// ClaimBaseline atomically transitions a baseline scan from unclaimed-pending
	// (last_progress_at IS NULL) to claimed-in-progress (last_progress_at = NOW()).
	// Returns true if the claim succeeded (this goroutine owns the baseline).
	// Returns false if another goroutine already claimed it (rows-affected = 0).
	ClaimBaseline(ctx context.Context, scanID string) (bool, error)

	// BumpBaselineProgress updates last_progress_at to signal liveness.
	// Returns true if the update succeeded. Returns false if the sweep reclaimed
	// the row (last_progress_at was reset to NULL) — goroutine must self-terminate.
	BumpBaselineProgress(ctx context.Context, scanID string) (bool, error)

	// SweepStaleBaselines finds baseline scans with no progress for staleSince duration,
	// resets them (last_progress_at = NULL), and returns the repo IDs needing restart.
	// Uses conditional UPDATE (last_progress_at < cutoff) so a concurrent progress bump
	// causes rows-affected=0 for that row — never restarts a live goroutine.
	SweepStaleBaselines(ctx context.Context, staleSince time.Duration) ([]int64, error)

	// GetBaselineStatus returns the baseline status for a repo:
	//   "none"        — no baseline scan row
	//   "pending"     — row exists, last_progress_at IS NULL (not yet claimed)
	//   "in_progress" — row exists, last_progress_at IS NOT NULL, status != 'verified'
	//   "complete"    — row exists, status = 'verified'
	GetBaselineStatus(ctx context.Context, repoID int64) (string, error)

	// FinalizeBaseline flips a baseline scan to verified in a single transaction
	// alongside the final capability/gap writes. Ordering guarantee: status='verified'
	// is written atomically with the last data batch — no gap between them.
	FinalizeBaseline(ctx context.Context, scanID string, capIDs []string, gaps []contracts.CoverageGap) error

	// T-11: external security findings (tass ingest)

	// GetCapabilityLocations returns all known (capID, category, file, line) tuples for a repo.
	// Used by tass ingest to join external findings against TASS capabilities.
	GetCapabilityLocations(ctx context.Context, repoID int64) ([]CapabilityLocation, error)
	// SaveIngestRun persists one ingest run header. Returns ErrDuplicateIngestSHA when
	// (repo_id, source, source_file_sha) already exists (D-2 idempotency guard).
	SaveIngestRun(ctx context.Context, run IngestRun) error
	// SaveExternalFindings persists all findings for a run in a single transaction.
	SaveExternalFindings(ctx context.Context, findings []ExternalFinding) error
	// GetExternalFindings returns all findings for a given run, ordered by bucket + finding_id.
	GetExternalFindings(ctx context.Context, runID string) ([]ExternalFinding, error)
	// AppendExternalFindingDisposition appends one disposition record (append-only, OO-3/D-57).
	AppendExternalFindingDisposition(ctx context.Context, d ExternalFindingDisposition) error
	// GetLatestExternalFindingDisposition returns the most recent disposition for a finding,
	// or nil if no disposition has been recorded yet.
	GetLatestExternalFindingDisposition(ctx context.Context, findingID string) (*ExternalFindingDisposition, error)

	Close() error
}

// OnboardingState holds the lifecycle timestamps for an installation.
// All fields are nil when the corresponding event has not yet occurred.
type OnboardingState struct {
	InstalledAt *time.Time
	FirstScanAt *time.Time
	NudgeSentAt *time.Time
}

// --- Domain types ---

type Installation struct {
	ID             int64
	AccountLogin   string
	AccountType    string // "Organization" or "User"
	InstalledAt    time.Time
	AccessToken    string
	TokenExpiresAt time.Time
}

type Repository struct {
	ID             int64
	InstallationID int64
	FullName       string
	DefaultBranch  string
	ManifestSHA    string
	CreatedAt      time.Time
}

type ScanStatus string

const (
	StatusPending  ScanStatus = "pending"
	StatusVerified ScanStatus = "verified"
	StatusExpired  ScanStatus = "expired"
)

type ScanResult struct {
	ID             string
	RepoID         int64
	InstallationID int64
	PRNumber       int
	HeadBranch     string // PR branch name — needed to commit manifest
	CommitSHA      string
	BaseSHA        string
	ScannedAt      time.Time
	ScanDurationMS int64
	Capabilities   []contracts.Capability
	NovelCount     int
	Status         ScanStatus
	CheckRunID     int64  // GitHub Check Run ID for updating check status
	CommentID      int64  // GitHub PR Comment ID for updating the comment
	FullName       string // e.g. "owner/repo" — joined from repositories
	CoverageGaps   []contracts.CoverageGap // files TASS could not scan; in-memory only
	PRMerged        *bool      // nil = pre-T-15 unknown, false = open, true = merged
	ScanKind        string     // 'pr' (default) or 'baseline' (D-52 / OQ-19)
	LastProgressAt  *time.Time // T-14b: bumped by baseline goroutine; nil = unclaimed
}

type VerificationDecision struct {
	ID            string
	ScanID        string
	CapabilityID  string
	Decision      contracts.VerificationDecision
	Justification string
	DecidedBy     string
	DecidedAt     time.Time
}

// DeveloperStats tracks decisions made by a specific developer.
type DeveloperStats struct {
	ConfirmCount int
	RevertCount  int
}

// CategoryStats tracks detected + decided capability counts per category.
type CategoryStats struct {
	TotalDetected int
	ConfirmCount  int
	RevertCount   int
}

type RepoStats struct {
	RepoID        int64
	TotalScans    int
	TotalCaps     int
	ConfirmCount  int
	RevertCount   int
	AvgDurationMS float64
	ByDeveloper   map[string]DeveloperStats
	ByCategory    map[string]CategoryStats
}

// RecentScan is a lightweight scan summary used for the dashboard recent-scans table.
// It is populated via a JOIN with repositories so callers get the full repo name without
// a second round-trip.
type RecentScan struct {
	ID         string
	RepoID     int64
	FullName   string // joined from repositories
	PRNumber   int
	HeadBranch string
	NovelCount int
	Status     ScanStatus
	ScannedAt  time.Time
}

// ManifestSnapshot records one manifest commit for the audit trail.
type ManifestSnapshot struct {
	ID          string
	RepoID      int64
	CommitSHA   string // PR head SHA at commit time
	ContentYAML string // full tass.manifest.yaml text
	CommittedBy string // GitHub login
	CommittedAt time.Time
}

// AuditEventKind distinguishes the two types of events in the audit trail.
type AuditEventKind string

const (
	AuditKindDecision AuditEventKind = "decision"
	AuditKindManifest AuditEventKind = "manifest"
)

// AuditEntry is one row in the merged audit timeline.
// Only the fields relevant to the Kind are populated.
type AuditEntry struct {
	Kind      AuditEventKind
	Timestamp time.Time
	// decision fields
	ScanID       string
	CapabilityID string
	Decision     string // "confirm" or "revert"
	DecidedBy    string
	PRMerged     *bool  // nil = pre-T-15 unknown; false = abandoned; true = merged
	// manifest fields
	CommitSHA   string
	CommittedBy string
}

// AuditEvent is one row in the tamper-evident audit_events table.
// Mirrors audit.AuditEvent — duplicated here to avoid circular imports.
type AuditEvent struct {
	ID         string
	Ts         time.Time
	TenantID   int64
	ActorGHID  int64
	ActorLogin string
	Repo       string
	Action     string
	TargetID   string
	BeforeJSON string
	AfterJSON  string
	IP         string
	UserAgent  string
	PrevHash   string
	Hash       string
}

// AuditChainRow is the minimal projection used by chain verification.
type AuditChainRow struct {
	ID         string
	Ts         string // RFC3339 stored string (not parsed, for hash stability)
	TenantID   int64
	ActorGHID  int64
	ActorLogin string
	Repo       string
	Action     string
	TargetID   string
	BeforeJSON string
	AfterJSON  string
	IP         string
	UserAgent  string
	PrevHash   string
	Hash       string
}

// RepoStatSummary is a lightweight per-repo row for the dashboard overview table.
type RepoStatSummary struct {
	RepoID       int64
	FullName     string
	TotalScans   int
	TotalCaps    int
	ConfirmCount int
	RevertCount  int
}

// InstallationStats aggregates analytics across all repos under one GitHub App installation.
type InstallationStats struct {
	InstallationID int64
	TotalRepos     int
	TotalScans     int
	TotalCaps      int
	ConfirmCount   int
	RevertCount    int
	ByDeveloper    map[string]DeveloperStats
}

// ConfirmedCapabilityFilter scopes GetConfirmedCapabilities results.
// Zero values mean "no filter" for each field.
type ConfirmedCapabilityFilter struct {
	Categories  []string  // empty = all categories
	RepoNames   []string  // empty = all repos
	From        time.Time // zero = no lower bound on confirmed_at
	To          time.Time // zero = no upper bound on confirmed_at
	ConfirmedBy string    // empty = all actors
	Search      string    // free-text match against name + evidence (case-insensitive)

	// Keyset pagination — ignored when PageSize == 0 (return all).
	// CursorTime + CursorID must both be set to enable cursor-based next-page fetch.
	// The caller gets the cursor values from the last row of the previous page.
	PageSize   int       // results per page; 0 = unlimited (legacy)
	CursorTime time.Time // decided_at of last row on previous page
	CursorID   string    // capability_id of last row on previous page

	// Column sort — safe allowlist enforced in resolveSort.
	// Allowed values: "", "confirmed_at" (default), "repo", "capability", "category".
	// Keyset cursor is disabled automatically for non-default sort columns.
	SortBy  string // sort column key
	SortDir string // "asc" | "desc"; default depends on column
}

// ConfirmedCapability is the result row for the cross-repo capability graph.
type ConfirmedCapability struct {
	RepoFullName string
	RepoID       int64
	CapabilityID string
	Name         string
	Category     string
	Evidence     string
	LocationFile string
	ConfirmedBy  string
	ConfirmedAt  time.Time
}

// CapabilityDecisionRow is one row in the governance audit timeline.
type CapabilityDecisionRow struct {
	DecisionID        string    // verification_decisions.id
	DecidedAt         time.Time
	CapabilityID      string
	Category          string // e.g. "network_access"
	Decision          string // "confirmed" or "reverted" (full word)
	ReviewerLogin     string // GitHub login of the reviewer
	JustificationFull string
	ManifestVersion   int
	PRNumber          int
	ManifestDiffURL   string // GitHub URL to manifest/commit for this decision
	RepoFullName      string // populated in cross-repo queries
	PRMerged          *bool  // nil = unknown, false = abandoned, true = merged
}

// CRSRow is one entry in capability_review_state.
type CRSRow struct {
	RepoID         int64
	CapID          string
	FirstSeenAt    time.Time
	LastSeenAt     time.Time
	LastSeenSHA    string
	Source         string // 'scan', 'init', 'backfill'
	LastSeenSource string // 'scan', 'init', 'backfill'
}

// CapabilityMeta is one row in capability_metadata.
// Identity fields (Name, Category, DetectionLayer) are first-writer-wins.
// Current-state fields (Confidence, Locations, LastSeenSHA) are last-writer-wins.
type CapabilityMeta struct {
	RepoID           int64
	CapID            string
	Name             string
	Category         contracts.CapCategory
	DetectionLayer   contracts.DetectionLayer
	Confidence       float64
	Locations        []contracts.CodeLocation
	LastSeenSHA      string
	MetadataSource   string     // 'scan', 'init', 'backfill'
	EvidenceLapsedAt *time.Time // FFF-1: set when lockfile is removed and coverage is lost
}

// CRSSeedEntry carries metadata for maybeSeedCRSFromManifest.
// Used to write both capability_review_state (source='init') and
// capability_metadata (metadata_source='init') in a single seeding call.
type CRSSeedEntry struct {
	CapID          string
	Name           string
	Category       contracts.CapCategory
	DetectionLayer contracts.DetectionLayer
	Confidence     float64
	LocationsJSON  string // pre-serialized JSON or empty string
}

// --- T-9 reconciliation types ---

// ReconciliationRun is one row from a `tass reconcile` invocation.
type ReconciliationRun struct {
	ID             string
	RepoID         int64
	RunAt          time.Time
	LogFile        string
	ObservationSHA string // SHA-256 of raw input log file (LL-2)
	ParsedRecords  int
	UniqueIPs      int
	RunBy          string
}

// ReconciliationFinding is one finding row from a reconciliation run.
type ReconciliationFinding struct {
	ID              string
	RunID           string
	RepoID          int64
	FindingType     string // "authorized_reach" | "unreviewed_reach" | "unauthorized_reach" | "unanalyzed_reach"
	IP              string
	Hostname        string
	Port            int
	HitCount        int
	DNSFailed       bool
	ClusterKey      string // "unresolved:{port}" for dns_failed endpoints (MM-2)
	MatchedCapID    string
	MatchedPattern  string
	MatchConfidence string // "explicit" | "scraped" | "" (LL-4)
}

// UnanalyzedEndpointState is the stable identity row for an unanalyzed_reach endpoint.
// Never deleted (NN-3) — dispositions FK to this table.
type UnanalyzedEndpointState struct {
	ID                  string
	RepoID              int64
	IP                  string
	Port                int
	ClusterKey          string
	FirstSeenAt         time.Time
	LastSeenAt          time.Time
	LastSeenRun         string
	DisposedKnownSetSHA string // known_set_sha when latest disposition was recorded
	DisposedHitCount    int    // hit_count snapshot when latest disposition was recorded
}

// UnanalyzedDisposition is one append-only row in the operator investigation record.
// recorded_by is server-resolved (D-36 / MM-3). No UPDATE, no DELETE ever.
type UnanalyzedDisposition struct {
	ID              string
	EndpointStateID string
	RepoID          int64
	Disposition     string // "benign" | "ticketed" | "false_positive"
	TicketRef       string
	Note            string
	RecordedBy      string
	RecordedAt      time.Time
	KnownSetSHA     string // observed state at decision time (MM-1 / NN-1)
	HitCountAtTime  int
}

// --- T-11 external findings types ---

// CapabilityLocation is a (capID, category, file, line) tuple used for the T-11 join.
// Loaded from capability_metadata.locations_json for a given repo.
type CapabilityLocation struct {
	CapID    string
	Category string
	File     string
	Line     int
}

// IngestRun records one tass ingest invocation (D-2 determinism).
type IngestRun struct {
	ID             string
	RepoID         int64
	Source         string // "claude-security"
	SourceFileSHA  string // CLAUDE-SECURITY-REVISION-<sha> tag
	ParsedCount    int
	MatchedCount   int
	UnmatchedCount int
	NoHintCount    int
	RunBy          string
	RunAt          time.Time
}

// ExternalFinding is one finding from an external security scanner, post-join.
type ExternalFinding struct {
	ID              string
	RunID           string
	RepoID          int64
	Source          string
	SourceFileSHA   string
	FindingID       string // original scanner ID, e.g. "F1"
	Title           string
	File            string
	Line            int
	Severity        string // "HIGH" | "MEDIUM" | "LOW"
	Confidence      string // "low" | "medium" | "high"
	Category        string // normalized slug
	CWEID           string
	Description     string
	ExploitScenario string
	Recommendation  string
	Snippet         string
	Symbol          string
	// PP-2: three distinct buckets, never collapsed.
	Bucket           string // "matched" | "unmatched" | "no_hint"
	MatchedCapID     string // empty for unmatched/no_hint
	MatchConfidence  string // "exact" | "proximity" | ""
	CategoryMismatch bool
	IngestedAt       time.Time
	IngestedBy       string
}

// ExternalFindingDisposition is one append-only disposition record (OO-3 Option A / D-57).
// No UPDATE, no DELETE ever.
type ExternalFindingDisposition struct {
	ID             string
	FindingID      string // FK to external_findings.id
	RepoID         int64
	Disposition    string // "investigated" | "benign" | "false_positive" | "ticketed"
	Note           string
	KnownSetSHA    string
	HitCountAtTime int
	RecordedBy     string
	RecordedAt     time.Time
}

// UnreviewedRepoSummary is one repo row in the /api/v1/unreviewed response.
type UnreviewedRepoSummary struct {
	RepoID               int64
	FullName             string
	TassInstalledAt      time.Time
	UnreviewedCount      int
	OldestUnreviewedDays int
	RevertedPresentCount int
}

// UnreviewedAggregate is the /api/v1/unreviewed response.
type UnreviewedAggregate struct {
	GeneratedAt        time.Time
	Repos              []UnreviewedRepoSummary
	PendingInitialScan []string // repo full_names registered but never successfully scanned
	BaselineInProgress []string // repo full_names with an in-progress baseline scan (T-14b)
}

// --- SQLiteStore ---

type SQLiteStore struct {
	db *sql.DB
}

// DB returns the underlying *sql.DB for callers that need raw query access
// (e.g. migration scripts, CLI tools, integration tests). Not for general use.
func (s *SQLiteStore) DB() *sql.DB { return s.db }

// Open opens (or creates) the SQLite database at the given path and runs migrations.
func Open(path string) (*SQLiteStore, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("storage: open db: %w", err)
	}

	// WAL mode for concurrent reads while writing
	if _, err := db.Exec("PRAGMA journal_mode=WAL;"); err != nil {
		return nil, fmt.Errorf("storage: set WAL mode: %w", err)
	}
	if _, err := db.Exec("PRAGMA foreign_keys=ON;"); err != nil {
		return nil, fmt.Errorf("storage: enable foreign keys: %w", err)
	}

	s := &SQLiteStore{db: db}
	if err := s.migrate(); err != nil {
		return nil, fmt.Errorf("storage: migrate: %w", err)
	}
	return s, nil
}

func (s *SQLiteStore) Close() error {
	return s.db.Close()
}

// DropSeedData removes all rows created by "tass seed" (installation ID 12345).
// Safe to call on a live database — only touches seed-specific rows.
func (s *SQLiteStore) DropSeedData(ctx context.Context) error {
	stmts := []string{
		`DELETE FROM verification_decisions WHERE scan_id IN (SELECT id FROM scan_results WHERE installation_id = 12345)`,
		`DELETE FROM scan_results WHERE installation_id = 12345`,
		`DELETE FROM repositories WHERE installation_id = 12345`,
		`DELETE FROM installations WHERE id = 12345`,
	}
	for _, q := range stmts {
		if _, err := s.db.ExecContext(ctx, q); err != nil {
			return fmt.Errorf("storage: DropSeedData: %w", err)
		}
	}
	return nil
}

// migrate runs all SQL files in migrations/ in lexicographic order,
// skipping any that have already been recorded in schema_migrations.
func (s *SQLiteStore) migrate() error {
	// Bootstrap the tracking table idempotently.
	if _, err := s.db.Exec(`CREATE TABLE IF NOT EXISTS schema_migrations (
		name       TEXT PRIMARY KEY,
		applied_at DATETIME DEFAULT CURRENT_TIMESTAMP
	)`); err != nil {
		return fmt.Errorf("create schema_migrations: %w", err)
	}

	entries, err := fs.ReadDir(migrationsFS, "migrations")
	if err != nil {
		return fmt.Errorf("read migrations dir: %w", err)
	}

	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".sql") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)

	for _, name := range names {
		var count int
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM schema_migrations WHERE name = ?`, name).Scan(&count); err != nil {
			return fmt.Errorf("check migration %s: %w", name, err)
		}
		if count > 0 {
			continue // already applied
		}

		data, err := migrationsFS.ReadFile("migrations/" + name)
		if err != nil {
			return fmt.Errorf("read migration %s: %w", name, err)
		}

		if _, err := s.db.Exec(string(data)); err != nil {
			// Treat idempotent-safe errors as already-applied rather than crashing.
			// This handles live DBs that had migrations applied before tracking existed.
			errStr := err.Error()
			if strings.Contains(errStr, "duplicate column name") || strings.Contains(errStr, "already exists") {
				slog.Warn("storage: migration already applied (no tracker), marking done", "migration", name)
			} else {
				return fmt.Errorf("run migration %s: %w", name, err)
			}
		}

		if _, err := s.db.Exec(`INSERT INTO schema_migrations (name) VALUES (?)`, name); err != nil {
			return fmt.Errorf("record migration %s: %w", name, err)
		}
	}
	return nil
}

// --- Installation ---

func (s *SQLiteStore) UpsertInstallation(ctx context.Context, inst Installation) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO installations (id, account_login, account_type, installed_at, access_token, token_expires_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			account_login    = excluded.account_login,
			account_type     = excluded.account_type,
			access_token     = excluded.access_token,
			token_expires_at = excluded.token_expires_at
	`, inst.ID, inst.AccountLogin, inst.AccountType,
		inst.InstalledAt.UTC(), inst.AccessToken, inst.TokenExpiresAt.UTC())
	if err != nil {
		return fmt.Errorf("storage: upsert installation %d: %w", inst.ID, err)
	}
	return nil
}

func (s *SQLiteStore) GetInstallation(ctx context.Context, id int64) (*Installation, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, account_login, account_type, installed_at, access_token, token_expires_at
		FROM installations WHERE id = ?
	`, id)
	var inst Installation
	var installedAt, tokenExp string
	err := row.Scan(&inst.ID, &inst.AccountLogin, &inst.AccountType,
		&installedAt, &inst.AccessToken, &tokenExp)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("storage: get installation %d: %w", id, err)
	}
	inst.InstalledAt, _ = time.Parse(time.RFC3339, installedAt)
	inst.TokenExpiresAt, _ = time.Parse(time.RFC3339, tokenExp)
	return &inst, nil
}

func (s *SQLiteStore) GetInstallationByLogin(ctx context.Context, accountLogin string) (*Installation, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, account_login, account_type, installed_at, access_token, token_expires_at
		FROM installations WHERE LOWER(account_login) = LOWER(?) LIMIT 1
	`, accountLogin)
	var inst Installation
	var installedAt, tokenExp string
	err := row.Scan(&inst.ID, &inst.AccountLogin, &inst.AccountType,
		&installedAt, &inst.AccessToken, &tokenExp)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("storage: get installation by login %q: %w", accountLogin, err)
	}
	inst.InstalledAt, _ = time.Parse(time.RFC3339, installedAt)
	inst.TokenExpiresAt, _ = time.Parse(time.RFC3339, tokenExp)
	return &inst, nil
}

// SetInstallationMeta persists solo_mode and (if not already set) installed_at.
// Called after installation.created to record the collaborator count result.
func (s *SQLiteStore) SetInstallationMeta(ctx context.Context, installationID int64, soloMode bool, installedAt time.Time) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE installations
		SET solo_mode   = ?,
		    installed_at = COALESCE(NULLIF(installed_at, ''), ?)
		WHERE id = ?
	`, soloMode, installedAt.UTC().Format(time.RFC3339), installationID)
	if err != nil {
		return fmt.Errorf("storage: set installation meta %d: %w", installationID, err)
	}
	return nil
}

// GetInstallationSoloMode returns the solo_mode flag for an installation.
// Returns false (not an error) when the row does not exist.
func (s *SQLiteStore) GetInstallationSoloMode(ctx context.Context, installationID int64) (bool, error) {
	var solo bool
	err := s.db.QueryRowContext(ctx,
		`SELECT solo_mode FROM installations WHERE id = ?`, installationID,
	).Scan(&solo)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("storage: get installation solo mode %d: %w", installationID, err)
	}
	return solo, nil
}

// --- Repository ---

func (s *SQLiteStore) UpsertRepository(ctx context.Context, repo Repository) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO repositories (id, installation_id, full_name, default_branch, manifest_sha, created_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			full_name      = excluded.full_name,
			default_branch = excluded.default_branch,
			manifest_sha   = excluded.manifest_sha
	`, repo.ID, repo.InstallationID, repo.FullName, repo.DefaultBranch,
		repo.ManifestSHA, repo.CreatedAt.UTC())
	if err != nil {
		return fmt.Errorf("storage: upsert repo %d: %w", repo.ID, err)
	}
	return nil
}

func (s *SQLiteStore) GetRepository(ctx context.Context, id int64) (*Repository, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, installation_id, full_name, default_branch, COALESCE(manifest_sha,''), created_at
		FROM repositories WHERE id = ?
	`, id)
	return scanRepository(row)
}

func (s *SQLiteStore) GetRepositoryByFullName(ctx context.Context, installationID int64, fullName string) (*Repository, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, installation_id, full_name, default_branch, COALESCE(manifest_sha,''), created_at
		FROM repositories WHERE installation_id = ? AND full_name = ?
	`, installationID, fullName)
	return scanRepository(row)
}

func (s *SQLiteStore) FindRepoByName(ctx context.Context, fullName string) (*Repository, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, installation_id, full_name, default_branch, COALESCE(manifest_sha,''), created_at
		FROM repositories WHERE full_name = ? LIMIT 1
	`, fullName)
	return scanRepository(row)
}

func (s *SQLiteStore) ListRepositoriesByInstallation(ctx context.Context, installationID int64) ([]Repository, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, installation_id, full_name, default_branch, COALESCE(manifest_sha,''), created_at
		FROM repositories WHERE installation_id = ?
		ORDER BY full_name
	`, installationID)
	if err != nil {
		return nil, fmt.Errorf("storage: list repos for installation %d: %w", installationID, err)
	}
	defer rows.Close()

	var out []Repository
	for rows.Next() {
		var r Repository
		var createdAt string
		if err := rows.Scan(&r.ID, &r.InstallationID, &r.FullName, &r.DefaultBranch, &r.ManifestSHA, &createdAt); err != nil {
			return nil, fmt.Errorf("storage: scan repository row: %w", err)
		}
		r.CreatedAt, _ = time.Parse(time.RFC3339, createdAt)
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: iterate repositories: %w", err)
	}
	return out, nil
}

func (s *SQLiteStore) UpdateManifestSHA(ctx context.Context, repoID int64, sha string) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE repositories SET manifest_sha = ? WHERE id = ?`, sha, repoID)
	if err != nil {
		return fmt.Errorf("storage: update manifest sha for repo %d: %w", repoID, err)
	}
	return nil
}

func scanRepository(row *sql.Row) (*Repository, error) {
	var r Repository
	var createdAt string
	err := row.Scan(&r.ID, &r.InstallationID, &r.FullName, &r.DefaultBranch, &r.ManifestSHA, &createdAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("storage: scan repository: %w", err)
	}
	r.CreatedAt, _ = time.Parse(time.RFC3339, createdAt)
	return &r, nil
}

// --- Scan results ---

func (s *SQLiteStore) SaveScan(ctx context.Context, scan ScanResult) error {
	capsJSON, err := json.Marshal(scan.Capabilities)
	if err != nil {
		return fmt.Errorf("storage: marshal capabilities: %w", err)
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO scan_results
			(id, repo_id, installation_id, pr_number, head_branch,
			 commit_sha, base_sha, scanned_at,
			 scan_duration_ms, capabilities_json, novel_count, status,
			 check_run_id, comment_id, pr_merged)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
	`, scan.ID, scan.RepoID, scan.InstallationID, scan.PRNumber, scan.HeadBranch,
		scan.CommitSHA, scan.BaseSHA,
		scan.ScannedAt.UTC(), scan.ScanDurationMS, string(capsJSON),
		scan.NovelCount, scan.Status, scan.CheckRunID, scan.CommentID)
	if err != nil {
		return fmt.Errorf("storage: save scan %s: %w", scan.ID, err)
	}
	return nil
}

// SaveBaselineScan writes the firstrun baseline scan record (scan_kind='baseline').
// Uses INSERT OR IGNORE so a second call for the same repo is a silent no-op —
// the partial unique index on (repo_id) WHERE scan_kind='baseline' enforces one
// baseline per repo (D-52). SaveScan is unchanged; the PR path stays plain INSERT.
// T-14b: writes status='pending' (not 'verified') — the async goroutine will
// claim via ClaimBaseline and eventually call FinalizeBaseline to flip to 'verified'.
func (s *SQLiteStore) SaveBaselineScan(ctx context.Context, scan ScanResult) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT OR IGNORE INTO scan_results
			(id, repo_id, installation_id, pr_number, head_branch,
			 commit_sha, base_sha, scanned_at,
			 scan_duration_ms, capabilities_json, novel_count, status,
			 check_run_id, comment_id, pr_merged, scan_kind)
		VALUES (?, ?, ?, 0, ?,
		        ?, '', ?,
		        0, '[]', 0, ?,
		        0, 0, NULL, 'baseline')
	`, scan.ID, scan.RepoID, scan.InstallationID, scan.HeadBranch,
		scan.CommitSHA, scan.ScannedAt.UTC(), StatusPending)
	if err != nil {
		return fmt.Errorf("storage: save baseline scan %s: %w", scan.ID, err)
	}
	return nil
}

func (s *SQLiteStore) GetScan(ctx context.Context, id string) (*ScanResult, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT sr.id, sr.repo_id, COALESCE(sr.installation_id,0), sr.pr_number, COALESCE(sr.head_branch,''),
		       sr.commit_sha, sr.base_sha, sr.scanned_at,
		       sr.scan_duration_ms, sr.capabilities_json, sr.novel_count, sr.status,
		       COALESCE(sr.check_run_id,0), COALESCE(sr.comment_id,0),
		       COALESCE(r.full_name,''), sr.pr_merged,
		       COALESCE(sr.scan_kind,'pr'), sr.last_progress_at
		FROM scan_results sr
		LEFT JOIN repositories r ON r.id = sr.repo_id
		WHERE sr.id = ?
	`, id)
	return scanScanResult(row)
}

func (s *SQLiteStore) GetScansByRepo(ctx context.Context, repoID int64, limit int) ([]ScanResult, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT sr.id, sr.repo_id, COALESCE(sr.installation_id,0), sr.pr_number, COALESCE(sr.head_branch,''),
		       sr.commit_sha, sr.base_sha, sr.scanned_at,
		       sr.scan_duration_ms, sr.capabilities_json, sr.novel_count, sr.status,
		       COALESCE(sr.check_run_id,0), COALESCE(sr.comment_id,0),
		       COALESCE(r.full_name,''), sr.pr_merged,
		       COALESCE(sr.scan_kind,'pr'), sr.last_progress_at
		FROM scan_results sr
		LEFT JOIN repositories r ON r.id = sr.repo_id
		WHERE sr.repo_id = ?
		ORDER BY sr.scanned_at DESC LIMIT ?
	`, repoID, limit)
	if err != nil {
		return nil, fmt.Errorf("storage: get scans by repo %d: %w", repoID, err)
	}
	defer rows.Close()

	var results []ScanResult
	for rows.Next() {
		sr, err := scanScanResult(rows)
		if err != nil {
			return nil, err
		}
		results = append(results, *sr)
	}
	return results, rows.Err()
}

func (s *SQLiteStore) UpdateScanStatus(ctx context.Context, id string, status ScanStatus) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE scan_results SET status = ? WHERE id = ?`, string(status), id)
	if err != nil {
		return fmt.Errorf("storage: update scan status %s: %w", id, err)
	}
	return nil
}

// scanScanResult works for both *sql.Row and *sql.Rows via the common interface.
type scanner interface {
	Scan(dest ...any) error
}

func scanScanResult(row scanner) (*ScanResult, error) {
	var sr ScanResult
	var scannedAt, capsJSON, status, scanKind string
	var prMergedRaw sql.NullInt64
	var lastProgressRaw sql.NullString
	err := row.Scan(&sr.ID, &sr.RepoID, &sr.InstallationID, &sr.PRNumber, &sr.HeadBranch,
		&sr.CommitSHA, &sr.BaseSHA,
		&scannedAt, &sr.ScanDurationMS, &capsJSON, &sr.NovelCount, &status,
		&sr.CheckRunID, &sr.CommentID, &sr.FullName, &prMergedRaw,
		&scanKind, &lastProgressRaw)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("storage: scan scan_result row: %w", err)
	}
	sr.ScannedAt, _ = time.Parse(time.RFC3339, scannedAt)
	sr.Status = ScanStatus(status)
	sr.ScanKind = scanKind
	if prMergedRaw.Valid {
		b := prMergedRaw.Int64 == 1
		sr.PRMerged = &b
	}
	if lastProgressRaw.Valid && lastProgressRaw.String != "" {
		t, _ := time.Parse(time.RFC3339, lastProgressRaw.String)
		sr.LastProgressAt = &t
	}
	if err := json.Unmarshal([]byte(capsJSON), &sr.Capabilities); err != nil {
		return nil, fmt.Errorf("storage: unmarshal capabilities: %w", err)
	}
	return &sr, nil
}

// --- Verification decisions ---

func (s *SQLiteStore) SaveDecision(ctx context.Context, d VerificationDecision) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT OR REPLACE INTO verification_decisions
			(id, scan_id, capability_id, decision, justification, decided_by, decided_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
	`, d.ID, d.ScanID, d.CapabilityID, string(d.Decision),
		d.Justification, d.DecidedBy,
		// Always store as RFC3339 string so lexicographic comparisons in the keyset
		// cursor and date-range filters work correctly against the stored values.
		d.DecidedAt.UTC().Format(time.RFC3339))
	if err != nil {
		return fmt.Errorf("storage: save decision %s: %w", d.ID, err)
	}
	return nil
}

func (s *SQLiteStore) GetDecisionsByScan(ctx context.Context, scanID string) ([]VerificationDecision, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, scan_id, capability_id, decision, COALESCE(justification,''), decided_by, decided_at
		FROM verification_decisions WHERE scan_id = ?
		ORDER BY decided_at ASC
	`, scanID)
	if err != nil {
		return nil, fmt.Errorf("storage: get decisions for scan %s: %w", scanID, err)
	}
	defer rows.Close()

	var decisions []VerificationDecision
	for rows.Next() {
		var d VerificationDecision
		var decidedAt, decision string
		if err := rows.Scan(&d.ID, &d.ScanID, &d.CapabilityID, &decision,
			&d.Justification, &d.DecidedBy, &decidedAt); err != nil {
			return nil, fmt.Errorf("storage: scan decision row: %w", err)
		}
		d.Decision = contracts.VerificationDecision(decision)
		d.DecidedAt, _ = time.Parse(time.RFC3339, decidedAt)
		decisions = append(decisions, d)
	}
	return decisions, rows.Err()
}

// --- Analytics ---

// GetStats returns aggregate scan and decision counts for a single repo.
// TotalCaps = SUM(novel_count) across ALL scans. NOT an authorization or review
// denominator — includes unreviewed_merged caps and double-counts caps seen in
// multiple scans. For authorization coverage use GetKnownCapIDs vs
// GetUnreviewedMergedCapIDs (OQ-20 / D-56).
func (s *SQLiteStore) GetStats(ctx context.Context, repoID int64) (*RepoStats, error) {
	stats := &RepoStats{
		RepoID:      repoID,
		ByDeveloper: make(map[string]DeveloperStats),
		ByCategory:  make(map[string]CategoryStats),
	}

	row := s.db.QueryRowContext(ctx, `
		SELECT COUNT(*), COALESCE(SUM(novel_count),0), COALESCE(AVG(scan_duration_ms),0)
		FROM scan_results WHERE repo_id = ? AND scan_kind = 'pr'
	`, repoID)
	if err := row.Scan(&stats.TotalScans, &stats.TotalCaps, &stats.AvgDurationMS); err != nil {
		return nil, fmt.Errorf("storage: get scan stats for repo %d: %w", repoID, err)
	}

	// Per-developer breakdown
	devRows, err := s.db.QueryContext(ctx, `
		SELECT vd.decided_by,
			SUM(CASE WHEN vd.decision = 'confirm' THEN 1 ELSE 0 END),
			SUM(CASE WHEN vd.decision = 'revert'  THEN 1 ELSE 0 END)
		FROM verification_decisions vd
		JOIN scan_results sr ON sr.id = vd.scan_id
		WHERE sr.repo_id = ? AND (sr.pr_merged IS NULL OR sr.pr_merged = 1)
		GROUP BY vd.decided_by
	`, repoID)
	if err != nil {
		return nil, fmt.Errorf("storage: get developer stats for repo %d: %w", repoID, err)
	}
	defer devRows.Close()
	for devRows.Next() {
		var dev string
		var ds DeveloperStats
		if err := devRows.Scan(&dev, &ds.ConfirmCount, &ds.RevertCount); err != nil {
			return nil, fmt.Errorf("storage: scan developer stats row: %w", err)
		}
		stats.ByDeveloper[dev] = ds
		stats.ConfirmCount += ds.ConfirmCount
		stats.RevertCount += ds.RevertCount
	}
	if err := devRows.Err(); err != nil {
		return nil, fmt.Errorf("storage: developer stats rows: %w", err)
	}

	// Build capID→category from scan capabilities, and count detections per category
	capIDToCategory, err := s.buildCapCategoryMap(ctx, repoID)
	if err != nil {
		return nil, err
	}
	for _, cat := range capIDToCategory {
		cs := stats.ByCategory[string(cat)]
		cs.TotalDetected++
		stats.ByCategory[string(cat)] = cs
	}

	// Per-category decision counts
	dcRows, err := s.db.QueryContext(ctx, `
		SELECT vd.capability_id, vd.decision
		FROM verification_decisions vd
		JOIN scan_results sr ON sr.id = vd.scan_id
		WHERE sr.repo_id = ? AND (sr.pr_merged IS NULL OR sr.pr_merged = 1)
	`, repoID)
	if err != nil {
		return nil, fmt.Errorf("storage: get decision category stats for repo %d: %w", repoID, err)
	}
	defer dcRows.Close()
	for dcRows.Next() {
		var capID, decision string
		if err := dcRows.Scan(&capID, &decision); err != nil {
			return nil, fmt.Errorf("storage: scan decision category row: %w", err)
		}
		cat, ok := capIDToCategory[capID]
		if !ok {
			continue
		}
		cs := stats.ByCategory[string(cat)]
		if decision == "confirm" {
			cs.ConfirmCount++
		} else {
			cs.RevertCount++
		}
		stats.ByCategory[string(cat)] = cs
	}
	if err := dcRows.Err(); err != nil {
		return nil, fmt.Errorf("storage: decision category stats rows: %w", err)
	}

	return stats, nil
}

// buildCapCategoryMap returns a unique capID→category map across all scans for a repo.
func (s *SQLiteStore) buildCapCategoryMap(ctx context.Context, repoID int64) (map[string]contracts.CapCategory, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT capabilities_json FROM scan_results WHERE repo_id = ?`, repoID)
	if err != nil {
		return nil, fmt.Errorf("storage: fetch capabilities for repo %d: %w", repoID, err)
	}
	defer rows.Close()
	result := make(map[string]contracts.CapCategory)
	for rows.Next() {
		var capsJSON string
		if err := rows.Scan(&capsJSON); err != nil {
			return nil, fmt.Errorf("storage: scan capabilities_json row: %w", err)
		}
		var caps []contracts.Capability
		if err := json.Unmarshal([]byte(capsJSON), &caps); err != nil {
			continue // skip malformed rows
		}
		for _, cap := range caps {
			result[cap.ID] = cap.Category
		}
	}
	return result, rows.Err()
}

func (s *SQLiteStore) GetRecentScans(ctx context.Context, installationID int64, limit int) ([]RecentScan, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT sr.id, r.id, r.full_name, sr.pr_number, COALESCE(sr.head_branch,''),
		       sr.novel_count, sr.status, sr.scanned_at
		FROM scan_results sr
		JOIN repositories r ON r.id = sr.repo_id
		WHERE r.installation_id = ? AND sr.scan_kind = 'pr'
		ORDER BY sr.scanned_at DESC
		LIMIT ?
	`, installationID, limit)
	if err != nil {
		return nil, fmt.Errorf("storage: get recent scans for installation %d: %w", installationID, err)
	}
	defer rows.Close()

	var scans []RecentScan
	for rows.Next() {
		var rs RecentScan
		var scannedAt, status string
		if err := rows.Scan(&rs.ID, &rs.RepoID, &rs.FullName, &rs.PRNumber, &rs.HeadBranch,
			&rs.NovelCount, &status, &scannedAt); err != nil {
			return nil, fmt.Errorf("storage: scan recent scan row: %w", err)
		}
		rs.ScannedAt, _ = time.Parse(time.RFC3339, scannedAt)
		rs.Status = ScanStatus(status)
		scans = append(scans, rs)
	}
	return scans, rows.Err()
}

func (s *SQLiteStore) SaveManifestSnapshot(ctx context.Context, snap ManifestSnapshot) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT OR REPLACE INTO manifest_history
			(id, repo_id, commit_sha, content_yaml, committed_by, committed_at)
		VALUES (?, ?, ?, ?, ?, ?)
	`, snap.ID, snap.RepoID, snap.CommitSHA, snap.ContentYAML,
		snap.CommittedBy, snap.CommittedAt.UTC().Format(time.RFC3339))
	if err != nil {
		return fmt.Errorf("storage: save manifest snapshot %s: %w", snap.ID, err)
	}
	return nil
}

func (s *SQLiteStore) GetManifestHistory(ctx context.Context, repoID int64, limit int) ([]ManifestSnapshot, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, repo_id, commit_sha, content_yaml, committed_by, committed_at
		FROM manifest_history WHERE repo_id = ?
		ORDER BY committed_at DESC LIMIT ?
	`, repoID, limit)
	if err != nil {
		return nil, fmt.Errorf("storage: get manifest history repo %d: %w", repoID, err)
	}
	defer rows.Close()
	var snaps []ManifestSnapshot
	for rows.Next() {
		var s ManifestSnapshot
		var at string
		if err := rows.Scan(&s.ID, &s.RepoID, &s.CommitSHA, &s.ContentYAML, &s.CommittedBy, &at); err != nil {
			return nil, fmt.Errorf("storage: scan manifest history row: %w", err)
		}
		s.CommittedAt, _ = time.Parse(time.RFC3339, at)
		snaps = append(snaps, s)
	}
	return snaps, rows.Err()
}

// GetAuditTrail returns a merged, time-ordered list of verification decisions and
// manifest commits for a repository. Zero-value from/to means "no bound".
func (s *SQLiteStore) GetAuditTrail(ctx context.Context, repoID int64, from, to time.Time) ([]AuditEntry, error) {
	if from.IsZero() {
		from = time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	}
	if to.IsZero() {
		to = time.Now().UTC().Add(48 * time.Hour)
	}
	fromStr := from.UTC().Format(time.RFC3339)
	toStr := to.UTC().Format(time.RFC3339)

	rows, err := s.db.QueryContext(ctx, `
		SELECT 'decision', vd.decided_at, vd.scan_id, vd.capability_id, vd.decision, vd.decided_by, '', '', sr.pr_merged
		FROM verification_decisions vd
		JOIN scan_results sr ON sr.id = vd.scan_id
		WHERE sr.repo_id = ? AND vd.decided_at >= ? AND vd.decided_at <= ?

		UNION ALL

		SELECT 'manifest', mh.committed_at, '', '', '', '', mh.commit_sha, mh.committed_by, NULL
		FROM manifest_history mh
		WHERE mh.repo_id = ? AND mh.committed_at >= ? AND mh.committed_at <= ?

		ORDER BY 2 DESC
	`, repoID, fromStr, toStr, repoID, fromStr, toStr)
	if err != nil {
		return nil, fmt.Errorf("storage: get audit trail repo %d: %w", repoID, err)
	}
	defer rows.Close()

	var entries []AuditEntry
	for rows.Next() {
		var e AuditEntry
		var kind, ts string
		var prMergedRaw sql.NullInt64
		if err := rows.Scan(&kind, &ts, &e.ScanID, &e.CapabilityID,
			&e.Decision, &e.DecidedBy, &e.CommitSHA, &e.CommittedBy, &prMergedRaw); err != nil {
			return nil, fmt.Errorf("storage: scan audit row: %w", err)
		}
		e.Kind = AuditEventKind(kind)
		e.Timestamp, _ = time.Parse(time.RFC3339, ts)
		if prMergedRaw.Valid {
			b := prMergedRaw.Int64 == 1
			e.PRMerged = &b
		}
		entries = append(entries, e)
	}
	return entries, rows.Err()
}

func (s *SQLiteStore) GetStatsByInstallation(ctx context.Context, installationID int64) (*InstallationStats, error) {
	stats := &InstallationStats{
		InstallationID: installationID,
		ByDeveloper:    make(map[string]DeveloperStats),
	}

	row := s.db.QueryRowContext(ctx, `
		SELECT COUNT(DISTINCT r.id), COUNT(sr.id),
			COALESCE(SUM(sr.novel_count),0)
		FROM repositories r
		LEFT JOIN scan_results sr ON sr.repo_id = r.id
		WHERE r.installation_id = ?
	`, installationID)
	if err := row.Scan(&stats.TotalRepos, &stats.TotalScans, &stats.TotalCaps); err != nil {
		return nil, fmt.Errorf("storage: get installation scan stats %d: %w", installationID, err)
	}

	devRows, err := s.db.QueryContext(ctx, `
		SELECT vd.decided_by,
			SUM(CASE WHEN vd.decision = 'confirm' THEN 1 ELSE 0 END),
			SUM(CASE WHEN vd.decision = 'revert'  THEN 1 ELSE 0 END)
		FROM verification_decisions vd
		JOIN scan_results sr ON sr.id = vd.scan_id
		JOIN repositories r ON r.id = sr.repo_id
		WHERE r.installation_id = ?
		GROUP BY vd.decided_by
	`, installationID)
	if err != nil {
		return nil, fmt.Errorf("storage: get installation developer stats %d: %w", installationID, err)
	}
	defer devRows.Close()
	for devRows.Next() {
		var dev string
		var ds DeveloperStats
		if err := devRows.Scan(&dev, &ds.ConfirmCount, &ds.RevertCount); err != nil {
			return nil, fmt.Errorf("storage: scan installation developer stats row: %w", err)
		}
		stats.ByDeveloper[dev] = ds
		stats.ConfirmCount += ds.ConfirmCount
		stats.RevertCount += ds.RevertCount
	}
	if err := devRows.Err(); err != nil {
		return nil, fmt.Errorf("storage: installation developer stats rows: %w", err)
	}

	return stats, nil
}

func (s *SQLiteStore) GetRepoStatsByInstallation(ctx context.Context, installationID int64) ([]RepoStatSummary, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT r.id, r.full_name,
			COUNT(DISTINCT sr.id),
			COALESCE(SUM(sr.novel_count), 0),
			COALESCE(SUM(CASE WHEN vd.decision = 'confirm' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN vd.decision = 'revert'  THEN 1 ELSE 0 END), 0)
		FROM repositories r
		LEFT JOIN scan_results sr ON sr.repo_id = r.id
		LEFT JOIN verification_decisions vd ON vd.scan_id = sr.id
		WHERE r.installation_id = ?
		GROUP BY r.id, r.full_name
		ORDER BY r.full_name
	`, installationID)
	if err != nil {
		return nil, fmt.Errorf("storage: GetRepoStatsByInstallation %d: %w", installationID, err)
	}
	defer rows.Close()
	var out []RepoStatSummary
	for rows.Next() {
		var rs RepoStatSummary
		if err := rows.Scan(&rs.RepoID, &rs.FullName, &rs.TotalScans, &rs.TotalCaps, &rs.ConfirmCount, &rs.RevertCount); err != nil {
			return nil, fmt.Errorf("storage: scan RepoStatSummary row: %w", err)
		}
		out = append(out, rs)
	}
	return out, rows.Err()
}

// GetBaselineStatusByInstallation returns baseline status per repo for all repos
// in an installation. Values: "none" / "pending" / "in_progress" / "complete".
func (s *SQLiteStore) GetBaselineStatusByInstallation(ctx context.Context, installationID int64) (map[int64]string, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT r.id,
			CASE
				WHEN sr.status IS NULL THEN 'none'
				WHEN sr.status = 'verified' THEN 'complete'
				WHEN sr.last_progress_at IS NOT NULL THEN 'in_progress'
				ELSE 'pending'
			END
		FROM repositories r
		LEFT JOIN scan_results sr ON sr.repo_id = r.id AND sr.scan_kind = 'baseline'
		WHERE r.installation_id = ?
	`, installationID)
	if err != nil {
		return nil, fmt.Errorf("storage: GetBaselineStatusByInstallation %d: %w", installationID, err)
	}
	defer rows.Close()
	out := make(map[int64]string)
	for rows.Next() {
		var repoID int64
		var status string
		if err := rows.Scan(&repoID, &status); err != nil {
			return nil, fmt.Errorf("storage: GetBaselineStatusByInstallation scan: %w", err)
		}
		out[repoID] = status
	}
	return out, rows.Err()
}

// GetUnreviewedMergedCountByInstallation returns unreviewed-merged cap count per repo
// for all repos in an installation. Mirrors GetUnreviewedMergedCapIDs but aggregated.
func (s *SQLiteStore) GetUnreviewedMergedCountByInstallation(ctx context.Context, installationID int64) (map[int64]int, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT sr.repo_id, COUNT(DISTINCT sci.cap_id)
		FROM scan_capability_ids sci
		JOIN scan_results sr ON sr.id = sci.scan_id
		JOIN repositories r ON r.id = sr.repo_id AND r.installation_id = ?
		WHERE (sr.pr_merged IS NULL OR sr.pr_merged = 1)
		  AND sr.scan_kind = 'pr'
		  AND NOT EXISTS (
		      SELECT 1 FROM verification_decisions vd
		      JOIN scan_results sr2 ON sr2.id = vd.scan_id
		      WHERE sr2.repo_id = sr.repo_id
		        AND (sr2.pr_merged IS NULL OR sr2.pr_merged = 1)
		        AND vd.capability_id = sci.cap_id
		  )
		  AND NOT EXISTS (
		      SELECT 1 FROM capability_review_state crs
		      WHERE crs.repo_id = sr.repo_id
		        AND `+baselineSourcesSQL+`
		        AND crs.cap_id = sci.cap_id
		  )
		GROUP BY sr.repo_id
	`, installationID)
	if err != nil {
		return nil, fmt.Errorf("storage: GetUnreviewedMergedCountByInstallation %d: %w", installationID, err)
	}
	defer rows.Close()
	out := make(map[int64]int)
	for rows.Next() {
		var repoID int64
		var cnt int
		if err := rows.Scan(&repoID, &cnt); err != nil {
			return nil, fmt.Errorf("storage: GetUnreviewedMergedCountByInstallation scan: %w", err)
		}
		out[repoID] = cnt
	}
	return out, rows.Err()
}

// GetUnanalyzedReachCountByInstallation returns the count of unanalyzed_reach findings
// from the latest reconciliation run per repo for all repos in an installation.
// unanalyzed_reach = egress observed at runtime with no matching declared capability.
func (s *SQLiteStore) GetUnanalyzedReachCountByInstallation(ctx context.Context, installationID int64) (map[int64]int, error) {
	rows, err := s.db.QueryContext(ctx, `
		WITH latest_runs AS (
		    SELECT repo_id, MAX(run_at) AS latest_at
		    FROM reconciliation_runs
		    GROUP BY repo_id
		)
		SELECT rr.repo_id, COUNT(rf.id)
		FROM latest_runs lr
		JOIN reconciliation_runs rr ON rr.repo_id = lr.repo_id AND rr.run_at = lr.latest_at
		JOIN reconciliation_findings rf ON rf.run_id = rr.id AND rf.finding_type = 'unanalyzed_reach'
		JOIN repositories r ON r.id = rr.repo_id AND r.installation_id = ?
		GROUP BY rr.repo_id
	`, installationID)
	if err != nil {
		return nil, fmt.Errorf("storage: GetUnanalyzedReachCountByInstallation %d: %w", installationID, err)
	}
	defer rows.Close()
	out := make(map[int64]int)
	for rows.Next() {
		var repoID int64
		var cnt int
		if err := rows.Scan(&repoID, &cnt); err != nil {
			return nil, fmt.Errorf("storage: GetUnanalyzedReachCountByInstallation scan: %w", err)
		}
		out[repoID] = cnt
	}
	return out, rows.Err()
}

// --- Tamper-evident audit events (NIST AU-9(3) / AU-10(3)) ---

func (s *SQLiteStore) SaveAuditEvent(ctx context.Context, evt AuditEvent) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("storage: SaveAuditEvent begin tx: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck

	var prevHash string
	err = tx.QueryRowContext(ctx,
		`SELECT hash FROM audit_events WHERE tenant_id = ? ORDER BY ts DESC, id DESC LIMIT 1`,
		evt.TenantID,
	).Scan(&prevHash)
	if err != nil && err.Error() != "sql: no rows in result set" {
		return fmt.Errorf("storage: SaveAuditEvent get prev_hash: %w", err)
	}

	tsStr := evt.Ts.UTC().Format(time.RFC3339Nano)
	input := auditHashInput{
		ID: evt.ID, Ts: tsStr, TenantID: evt.TenantID,
		ActorGHID: evt.ActorGHID, ActorLogin: evt.ActorLogin,
		Repo: evt.Repo, Action: evt.Action, TargetID: evt.TargetID,
		BeforeJSON: evt.BeforeJSON, AfterJSON: evt.AfterJSON,
		IP: evt.IP, UserAgent: evt.UserAgent, PrevHash: prevHash,
	}
	hash, err := computeAuditHash(prevHash, input)
	if err != nil {
		return fmt.Errorf("storage: SaveAuditEvent compute hash: %w", err)
	}

	_, err = tx.ExecContext(ctx, `
		INSERT OR IGNORE INTO audit_events
		  (id, ts, tenant_id, actor_gh_id, actor_login, repo, action,
		   target_id, before_json, after_json, ip, user_agent, prev_hash, hash)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		evt.ID, tsStr,
		evt.TenantID, evt.ActorGHID, evt.ActorLogin,
		evt.Repo, evt.Action, evt.TargetID,
		evt.BeforeJSON, evt.AfterJSON,
		evt.IP, evt.UserAgent,
		prevHash, hash,
	)
	if err != nil {
		return fmt.Errorf("storage: SaveAuditEvent insert: %w", err)
	}
	return tx.Commit()
}

func (s *SQLiteStore) GetAuditEvents(ctx context.Context, tenantID int64, repo string, limit, offset int) ([]AuditEvent, error) {
	var rows *sql.Rows
	var err error
	if repo == "" {
		rows, err = s.db.QueryContext(ctx, `
			SELECT id, ts, tenant_id, actor_gh_id, actor_login, repo, action,
			       target_id, before_json, after_json, ip, user_agent, prev_hash, hash
			FROM audit_events WHERE tenant_id = ?
			ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?`,
			tenantID, limit, offset)
	} else {
		rows, err = s.db.QueryContext(ctx, `
			SELECT id, ts, tenant_id, actor_gh_id, actor_login, repo, action,
			       target_id, before_json, after_json, ip, user_agent, prev_hash, hash
			FROM audit_events WHERE tenant_id = ? AND repo = ?
			ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?`,
			tenantID, repo, limit, offset)
	}
	if err != nil {
		return nil, fmt.Errorf("storage: GetAuditEvents: %w", err)
	}
	defer rows.Close()
	return scanAuditEventRows(rows)
}

func (s *SQLiteStore) GetLastAuditHash(ctx context.Context, tenantID int64) (string, error) {
	var h string
	err := s.db.QueryRowContext(ctx,
		`SELECT hash FROM audit_events WHERE tenant_id = ? ORDER BY ts DESC, id DESC LIMIT 1`,
		tenantID,
	).Scan(&h)
	if err == sql.ErrNoRows {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("storage: GetLastAuditHash: %w", err)
	}
	return h, nil
}

func (s *SQLiteStore) GetAuditChainRows(ctx context.Context, tenantID int64) ([]AuditChainRow, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, ts, tenant_id, actor_gh_id, actor_login, repo, action,
		       target_id, before_json, after_json, ip, user_agent, prev_hash, hash
		FROM audit_events WHERE tenant_id = ?
		ORDER BY ts ASC, id ASC`,
		tenantID)
	if err != nil {
		return nil, fmt.Errorf("storage: GetAuditChainRows: %w", err)
	}
	defer rows.Close()

	var out []AuditChainRow
	for rows.Next() {
		var r AuditChainRow
		if err := rows.Scan(
			&r.ID, &r.Ts, &r.TenantID, &r.ActorGHID, &r.ActorLogin,
			&r.Repo, &r.Action, &r.TargetID,
			&r.BeforeJSON, &r.AfterJSON, &r.IP, &r.UserAgent,
			&r.PrevHash, &r.Hash,
		); err != nil {
			return nil, fmt.Errorf("storage: GetAuditChainRows scan: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func scanAuditEventRows(rows *sql.Rows) ([]AuditEvent, error) {
	var out []AuditEvent
	for rows.Next() {
		var e AuditEvent
		var ts string
		if err := rows.Scan(
			&e.ID, &ts, &e.TenantID, &e.ActorGHID, &e.ActorLogin,
			&e.Repo, &e.Action, &e.TargetID,
			&e.BeforeJSON, &e.AfterJSON, &e.IP, &e.UserAgent,
			&e.PrevHash, &e.Hash,
		); err != nil {
			return nil, fmt.Errorf("storage: scan audit event row: %w", err)
		}
		t, _ := time.Parse(time.RFC3339Nano, ts)
		e.Ts = t
		out = append(out, e)
	}
	return out, rows.Err()
}

// --- Hash chain helpers (mirrors audit.chain to avoid circular import) ---

type auditHashInput struct {
	ID         string `json:"id"`
	Ts         string `json:"ts"`
	TenantID   int64  `json:"tenant_id"`
	ActorGHID  int64  `json:"actor_gh_id"`
	ActorLogin string `json:"actor_login"`
	Repo       string `json:"repo"`
	Action     string `json:"action"`
	TargetID   string `json:"target_id"`
	BeforeJSON string `json:"before_json"`
	AfterJSON  string `json:"after_json"`
	IP         string `json:"ip"`
	UserAgent  string `json:"user_agent"`
	PrevHash   string `json:"prev_hash"`
}

func computeAuditHash(prevHash string, input auditHashInput) (string, error) {
	b, err := json.Marshal(input)
	if err != nil {
		return "", err
	}
	var generic any
	_ = json.Unmarshal(b, &generic)
	canonical, _ := json.Marshal(sortCanonicalKeys(generic))

	h := sha256New()
	h.Write([]byte(prevHash))
	h.Write(canonical)
	return hex.EncodeToString(h.Sum(nil)), nil
}

func sortCanonicalKeys(v any) any {
	switch val := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var sb strings.Builder
		sb.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				sb.WriteByte(',')
			}
			kb, _ := json.Marshal(k)
			vb, _ := json.Marshal(sortCanonicalKeys(val[k]))
			sb.Write(kb)
			sb.WriteByte(':')
			sb.Write(vb)
		}
		sb.WriteByte('}')
		var out any
		_ = json.Unmarshal([]byte(sb.String()), &out)
		return out
	case []any:
		for i, item := range val {
			val[i] = sortCanonicalKeys(item)
		}
		return val
	default:
		return v
	}
}

// --- Capability graph ---

// resolveSort maps a caller-supplied sort key to a safe SQL column name and
// normalised direction string. The column name is injected directly into the
// query, so only the explicit allowlist is used — never raw user input.
func resolveSort(sortBy, sortDir string) (col, dir string) {
	dir = "DESC" // safe default
	if strings.EqualFold(sortDir, "asc") {
		dir = "ASC"
	} else if strings.EqualFold(sortDir, "desc") {
		dir = "DESC"
	}
	switch strings.ToLower(sortBy) {
	case "repo":
		return "repo_full_name", dir
	case "capability":
		return "cap_name", dir
	case "category":
		return "category", dir
	default:
		// confirmed_at: default to DESC (newest first) unless caller explicitly chose ASC
		if sortDir == "" {
			dir = "DESC"
		}
		return "decided_at", dir
	}
}

// GetConfirmedCapabilities returns the current-state confirmed capabilities for an
// installation: for each (repo, capabilityID) pair the latest decision wins.
// Only "confirm" decisions are included; "revert" decisions exclude the capability.
//
// The implementation uses a CTE with ROW_NUMBER() OVER (PARTITION BY repo_id, cap_id
// ORDER BY decided_at DESC) so deduplication happens at the SQL layer instead of Go.
// All filter, sort, and keyset-cursor predicates are pushed into the SQL query.
//
// Pagination contract:
//   - When f.PageSize > 0 the query fetches PageSize+1 rows.
//   - If the returned slice has length == PageSize+1 there is a next page.
//   - The caller should strip the extra row and use the last kept row's
//     ConfirmedAt / CapabilityID as the next CursorTime / CursorID.
func (s *SQLiteStore) GetConfirmedCapabilities(ctx context.Context, installationID int64, f ConfirmedCapabilityFilter) ([]ConfirmedCapability, error) {
	// --- CTE: deduplicate by (repo, capability) using ROW_NUMBER ---
	// Category and repo filters go inside the CTE so they run before the
	// window function, keeping the intermediate result set small.
	cte := `WITH latest AS (
  SELECT
    r.full_name                                            AS repo_full_name,
    r.id                                                   AS repo_id,
    json_extract(c.value, '$.id')                          AS cap_id,
    COALESCE(json_extract(c.value, '$.name'), '')          AS cap_name,
    COALESCE(json_extract(c.value, '$.category'), '')      AS category,
    COALESCE(json_extract(c.value, '$.raw_evidence'), '')  AS evidence,
    COALESCE(json_extract(c.value, '$.location.file'), '') AS location_file,
    vd.decided_by,
    vd.decided_at,
    vd.decision,
    ROW_NUMBER() OVER (
      PARTITION BY r.id, json_extract(c.value, '$.id')
      ORDER BY vd.decided_at DESC
    ) AS rn
  FROM verification_decisions vd
  JOIN scan_results  sr ON sr.id = vd.scan_id
  JOIN repositories  r  ON r.id  = sr.repo_id
  JOIN json_each(sr.capabilities_json) c
    ON json_extract(c.value, '$.id') = vd.capability_id
  WHERE r.installation_id = ?`

	args := []any{installationID}

	if len(f.Categories) > 0 {
		ph := make([]string, len(f.Categories))
		for i, cat := range f.Categories {
			ph[i] = "?"
			args = append(args, cat)
		}
		cte += "\n  AND json_extract(c.value, '$.category') IN (" + strings.Join(ph, ",") + ")"
	}
	if len(f.RepoNames) > 0 {
		ph := make([]string, len(f.RepoNames))
		for i, repo := range f.RepoNames {
			ph[i] = "?"
			args = append(args, repo)
		}
		cte += "\n  AND r.full_name IN (" + strings.Join(ph, ",") + ")"
	}
	cte += "\n)"

	// --- Outer SELECT over the CTE ---
	outer := `
SELECT repo_full_name, repo_id, cap_id, cap_name, category, evidence, location_file, decided_by, decided_at
FROM latest
WHERE rn = 1
  AND decision = 'confirm'`

	// Date range filters (RFC3339 string comparison is correct for UTC timestamps)
	if !f.From.IsZero() {
		outer += "\n  AND decided_at >= ?"
		args = append(args, f.From.UTC().Format(time.RFC3339))
	}
	if !f.To.IsZero() {
		outer += "\n  AND decided_at <= ?"
		args = append(args, f.To.UTC().Format(time.RFC3339))
	}
	// Confirmed-by filter
	if f.ConfirmedBy != "" {
		outer += "\n  AND LOWER(decided_by) = LOWER(?)"
		args = append(args, f.ConfirmedBy)
	}
	// Free-text search
	if f.Search != "" {
		outer += "\n  AND (LOWER(cap_name) LIKE ? OR LOWER(evidence) LIKE ?)"
		like := "%" + strings.ToLower(f.Search) + "%"
		args = append(args, like, like)
	}
	// Keyset cursor — only applied for the default confirmed_at sort to ensure
	// stable pagination semantics. Other sort columns fetch without a cursor.
	sortCol, sortDir := resolveSort(f.SortBy, f.SortDir)
	if !f.CursorTime.IsZero() && f.CursorID != "" && sortCol == "decided_at" {
		cursorTS := f.CursorTime.UTC().Format(time.RFC3339)
		if sortDir == "DESC" {
			outer += "\n  AND (decided_at < ? OR (decided_at = ? AND cap_id > ?))"
		} else {
			outer += "\n  AND (decided_at > ? OR (decided_at = ? AND cap_id > ?))"
		}
		args = append(args, cursorTS, cursorTS, f.CursorID)
	}

	// ORDER BY (column is from the safe allowlist, not raw user input)
	outer += fmt.Sprintf("\nORDER BY %s %s, cap_id ASC", sortCol, sortDir)

	// LIMIT — fetch one extra row to detect "has more" without a COUNT query
	if f.PageSize > 0 {
		outer += fmt.Sprintf("\nLIMIT %d", f.PageSize+1)
	}

	rows, err := s.db.QueryContext(ctx, cte+outer, args...)
	if err != nil {
		return nil, fmt.Errorf("storage: get confirmed capabilities: %w", err)
	}
	defer rows.Close()

	var results []ConfirmedCapability
	for rows.Next() {
		var (
			cap       ConfirmedCapability
			decidedAt string
		)
		if err := rows.Scan(
			&cap.RepoFullName, &cap.RepoID,
			&cap.CapabilityID, &cap.Name, &cap.Category,
			&cap.Evidence, &cap.LocationFile,
			&cap.ConfirmedBy, &decidedAt,
		); err != nil {
			return nil, fmt.Errorf("storage: scan confirmed capability row: %w", err)
		}
		cap.ConfirmedAt, _ = time.Parse(time.RFC3339, decidedAt)
		results = append(results, cap)
	}
	return results, rows.Err()
}

// ListRepoNamesForInstallation returns the full_name of every repo in the install.
// Used to populate the graph filter's repo multi-select.
func (s *SQLiteStore) ListRepoNamesForInstallation(ctx context.Context, installationID int64) ([]string, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT full_name FROM repositories WHERE installation_id = ? ORDER BY full_name`,
		installationID)
	if err != nil {
		return nil, fmt.Errorf("storage: list repo names: %w", err)
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		names = append(names, name)
	}
	return names, rows.Err()
}

// --- Governance audit queries ---

func (s *SQLiteStore) GetReviewCoverage(ctx context.Context, repoID int64) (reviewed, total int, err error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT
			COALESCE((
				SELECT COUNT(*)
				FROM verification_decisions
				WHERE scan_id IN (SELECT id FROM scan_results WHERE repo_id = ? AND (pr_merged IS NULL OR pr_merged = 1))
			), 0),
			COALESCE((SELECT SUM(novel_count) FROM scan_results WHERE repo_id = ?), 0)
	`, repoID, repoID)
	err = row.Scan(&reviewed, &total)
	return
}

func (s *SQLiteStore) GetRubberStampRisk(ctx context.Context, repoID int64) (medianRate float64, err error) {
	sqlRows, err := s.db.QueryContext(ctx, `
		SELECT
			SUM(CASE WHEN decision = 'confirm' THEN 1.0 ELSE 0.0 END) / CAST(COUNT(*) AS REAL) AS rate
		FROM verification_decisions
		WHERE scan_id IN (SELECT id FROM scan_results WHERE repo_id = ? AND (pr_merged IS NULL OR pr_merged = 1))
		GROUP BY decided_by
		HAVING COUNT(*) > 0
	`, repoID)
	if err != nil {
		return 0, fmt.Errorf("storage: rubber stamp risk repo %d: %w", repoID, err)
	}
	defer sqlRows.Close()

	var rates []float64
	for sqlRows.Next() {
		var r float64
		if err := sqlRows.Scan(&r); err != nil {
			continue
		}
		rates = append(rates, r)
	}
	if len(rates) == 0 {
		return 0, nil
	}
	sort.Float64s(rates)
	n := len(rates)
	if n%2 == 0 {
		medianRate = (rates[n/2-1] + rates[n/2]) / 2
	} else {
		medianRate = rates[n/2]
	}
	return medianRate, nil
}

func (s *SQLiteStore) GetManifestVersion(ctx context.Context, repoID int64) (version int, sha string, updatedAt time.Time, err error) {
	err = s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM manifest_history WHERE repo_id = ?`, repoID,
	).Scan(&version)
	if err != nil {
		return
	}
	if version == 0 {
		return
	}
	var updatedAtStr string
	scanErr := s.db.QueryRowContext(ctx, `
		SELECT commit_sha, committed_at FROM manifest_history
		WHERE repo_id = ? ORDER BY committed_at DESC LIMIT 1
	`, repoID).Scan(&sha, &updatedAtStr)
	if scanErr != nil && scanErr != sql.ErrNoRows {
		err = scanErr
		return
	}
	updatedAt, _ = time.Parse(time.RFC3339, updatedAtStr)
	return
}

func (s *SQLiteStore) GetDecisionHistory(ctx context.Context, repoID int64,
	developerFilter, categoryFilter, decisionFilter string,
	limit int, cursorTime time.Time, cursorID string,
) ([]CapabilityDecisionRow, bool, error) {
	query := `
		SELECT
			vd.id,
			vd.decided_at,
			vd.capability_id,
			COALESCE(json_extract(c.value, '$.category'), '') AS category,
			vd.decision,
			vd.decided_by,
			COALESCE(vd.justification, ''),
			sr.pr_number,
			COALESCE(r.full_name, ''),
			COALESCE(sr.commit_sha, ''),
			sr.pr_merged
		FROM verification_decisions vd
		JOIN scan_results sr ON sr.id = vd.scan_id
		JOIN repositories r ON r.id = sr.repo_id
		LEFT JOIN json_each(sr.capabilities_json) AS c
			ON json_extract(c.value, '$.id') = vd.capability_id
		WHERE sr.repo_id = ?`

	args := []interface{}{repoID}

	if developerFilter != "" {
		query += ` AND LOWER(vd.decided_by) = LOWER(?)`
		args = append(args, developerFilter)
	}
	if categoryFilter != "" {
		query += ` AND json_extract(c.value, '$.category') = ?`
		args = append(args, categoryFilter)
	}
	if decisionFilter != "" {
		// Normalize display values to DB values
		dbDecision := decisionFilter
		if decisionFilter == "confirmed" {
			dbDecision = "confirm"
		} else if decisionFilter == "reverted" {
			dbDecision = "revert"
		}
		query += ` AND vd.decision = ?`
		args = append(args, dbDecision)
	}
	if !cursorTime.IsZero() && cursorID != "" {
		cursorTS := cursorTime.UTC().Format(time.RFC3339)
		query += ` AND (vd.decided_at < ? OR (vd.decided_at = ? AND vd.id < ?))`
		args = append(args, cursorTS, cursorTS, cursorID)
	}
	query += ` ORDER BY vd.decided_at DESC, vd.id DESC LIMIT ?`
	args = append(args, limit+1)

	sqlRows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, false, fmt.Errorf("storage: decision history repo %d: %w", repoID, err)
	}
	defer sqlRows.Close()

	var rows []CapabilityDecisionRow
	for sqlRows.Next() {
		var row CapabilityDecisionRow
		var decidedAtStr, fullName, commitSHA string
		var prMergedRaw sql.NullInt64
		if err := sqlRows.Scan(
			&row.DecisionID, &decidedAtStr, &row.CapabilityID, &row.Category,
			&row.Decision, &row.ReviewerLogin, &row.JustificationFull,
			&row.PRNumber, &fullName, &commitSHA, &prMergedRaw,
		); err != nil {
			continue
		}
		row.DecidedAt, _ = time.Parse(time.RFC3339, decidedAtStr)
		if row.Decision == "confirm" {
			row.Decision = "confirmed"
		} else if row.Decision == "revert" {
			row.Decision = "reverted"
		}
		row.RepoFullName = fullName
		if fullName != "" && commitSHA != "" {
			row.ManifestDiffURL = "https://github.com/" + fullName + "/commit/" + commitSHA
		}
		if prMergedRaw.Valid {
			b := prMergedRaw.Int64 == 1
			row.PRMerged = &b
		}
		rows = append(rows, row)
	}
	if err := sqlRows.Err(); err != nil {
		return nil, false, fmt.Errorf("storage: decision history scan: %w", err)
	}

	hasMore := len(rows) > limit
	if hasMore {
		rows = rows[:limit]
	}
	return rows, hasMore, nil
}

func (s *SQLiteStore) GetReviewCoverageForInstallation(ctx context.Context, installationID int64) (reviewed, total int, err error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT
			COALESCE((
				SELECT COUNT(*)
				FROM verification_decisions
				WHERE scan_id IN (SELECT id FROM scan_results WHERE installation_id = ? AND (pr_merged IS NULL OR pr_merged = 1))
			), 0),
			COALESCE((SELECT SUM(novel_count) FROM scan_results WHERE installation_id = ?), 0)
	`, installationID, installationID)
	err = row.Scan(&reviewed, &total)
	return
}

func (s *SQLiteStore) GetRubberStampRiskForInstallation(ctx context.Context, installationID int64) (medianRate float64, err error) {
	sqlRows, err := s.db.QueryContext(ctx, `
		SELECT
			SUM(CASE WHEN decision = 'confirm' THEN 1.0 ELSE 0.0 END) / CAST(COUNT(*) AS REAL) AS rate
		FROM verification_decisions
		WHERE scan_id IN (SELECT id FROM scan_results WHERE installation_id = ? AND (pr_merged IS NULL OR pr_merged = 1))
		GROUP BY decided_by
		HAVING COUNT(*) > 0
	`, installationID)
	if err != nil {
		return 0, fmt.Errorf("storage: rubber stamp risk inst %d: %w", installationID, err)
	}
	defer sqlRows.Close()

	var rates []float64
	for sqlRows.Next() {
		var r float64
		if err := sqlRows.Scan(&r); err != nil {
			continue
		}
		rates = append(rates, r)
	}
	if len(rates) == 0 {
		return 0, nil
	}
	sort.Float64s(rates)
	n := len(rates)
	if n%2 == 0 {
		medianRate = (rates[n/2-1] + rates[n/2]) / 2
	} else {
		medianRate = rates[n/2]
	}
	return medianRate, nil
}

func (s *SQLiteStore) GetDecisionHistoryForInstallation(ctx context.Context, installationID int64,
	developerFilter, categoryFilter, decisionFilter string,
	limit int, cursorTime time.Time, cursorID string,
) ([]CapabilityDecisionRow, bool, error) {
	query := `
		SELECT
			vd.id,
			vd.decided_at,
			vd.capability_id,
			COALESCE(json_extract(c.value, '$.category'), '') AS category,
			vd.decision,
			vd.decided_by,
			COALESCE(vd.justification, ''),
			sr.pr_number,
			COALESCE(r.full_name, ''),
			COALESCE(sr.commit_sha, ''),
			sr.pr_merged
		FROM verification_decisions vd
		JOIN scan_results sr ON sr.id = vd.scan_id
		JOIN repositories r ON r.id = sr.repo_id
		LEFT JOIN json_each(sr.capabilities_json) AS c
			ON json_extract(c.value, '$.id') = vd.capability_id
		WHERE sr.installation_id = ?`

	args := []interface{}{installationID}

	if developerFilter != "" {
		query += ` AND LOWER(vd.decided_by) = LOWER(?)`
		args = append(args, developerFilter)
	}
	if categoryFilter != "" {
		query += ` AND json_extract(c.value, '$.category') = ?`
		args = append(args, categoryFilter)
	}
	if decisionFilter != "" {
		dbDecision := decisionFilter
		if decisionFilter == "confirmed" {
			dbDecision = "confirm"
		} else if decisionFilter == "reverted" {
			dbDecision = "revert"
		}
		query += ` AND vd.decision = ?`
		args = append(args, dbDecision)
	}
	if !cursorTime.IsZero() && cursorID != "" {
		cursorTS := cursorTime.UTC().Format(time.RFC3339)
		query += ` AND (vd.decided_at < ? OR (vd.decided_at = ? AND vd.id < ?))`
		args = append(args, cursorTS, cursorTS, cursorID)
	}
	query += ` ORDER BY vd.decided_at DESC, vd.id DESC LIMIT ?`
	args = append(args, limit+1)

	sqlRows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, false, fmt.Errorf("storage: decision history inst %d: %w", installationID, err)
	}
	defer sqlRows.Close()

	var rows []CapabilityDecisionRow
	for sqlRows.Next() {
		var row CapabilityDecisionRow
		var decidedAtStr, fullName, commitSHA string
		var prMergedRaw sql.NullInt64
		if err := sqlRows.Scan(
			&row.DecisionID, &decidedAtStr, &row.CapabilityID, &row.Category,
			&row.Decision, &row.ReviewerLogin, &row.JustificationFull,
			&row.PRNumber, &fullName, &commitSHA, &prMergedRaw,
		); err != nil {
			continue
		}
		row.DecidedAt, _ = time.Parse(time.RFC3339, decidedAtStr)
		if row.Decision == "confirm" {
			row.Decision = "confirmed"
		} else if row.Decision == "revert" {
			row.Decision = "reverted"
		}
		row.RepoFullName = fullName
		if fullName != "" && commitSHA != "" {
			row.ManifestDiffURL = "https://github.com/" + fullName + "/commit/" + commitSHA
		}
		if prMergedRaw.Valid {
			b := prMergedRaw.Int64 == 1
			row.PRMerged = &b
		}
		rows = append(rows, row)
	}
	if err := sqlRows.Err(); err != nil {
		return nil, false, fmt.Errorf("storage: decision history inst scan: %w", err)
	}

	hasMore := len(rows) > limit
	if hasMore {
		rows = rows[:limit]
	}
	return rows, hasMore, nil
}

// --- Onboarding state ---

// SetFirstScanAt records the time of the first successful scan for an installation.
// It is a no-op if first_scan_at is already set (COALESCE preserves the original value).
func (s *SQLiteStore) SetFirstScanAt(ctx context.Context, installationID int64, t time.Time) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE installations
		SET first_scan_at = COALESCE(first_scan_at, ?)
		WHERE id = ?
	`, t.UTC().Format(time.RFC3339), installationID)
	if err != nil {
		return fmt.Errorf("storage: set first scan at %d: %w", installationID, err)
	}
	return nil
}

// SetColdStartNudgeSentAt records when the cold-start nudge email was sent.
func (s *SQLiteStore) SetColdStartNudgeSentAt(ctx context.Context, installationID int64, t time.Time) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE installations
		SET cold_start_nudge_sent_at = ?
		WHERE id = ?
	`, t.UTC().Format(time.RFC3339), installationID)
	if err != nil {
		return fmt.Errorf("storage: set cold start nudge sent at %d: %w", installationID, err)
	}
	return nil
}

// GetOnboardingState returns the lifecycle timestamps for an installation.
func (s *SQLiteStore) GetOnboardingState(ctx context.Context, installationID int64) (OnboardingState, error) {
	var installedAtStr, firstScanAtStr, nudgeSentAtStr sql.NullString
	err := s.db.QueryRowContext(ctx, `
		SELECT installed_at, first_scan_at, cold_start_nudge_sent_at
		FROM installations WHERE id = ?
	`, installationID).Scan(&installedAtStr, &firstScanAtStr, &nudgeSentAtStr)
	if err == sql.ErrNoRows {
		return OnboardingState{}, nil
	}
	if err != nil {
		return OnboardingState{}, fmt.Errorf("storage: get onboarding state %d: %w", installationID, err)
	}
	state := OnboardingState{}
	if installedAtStr.Valid && installedAtStr.String != "" {
		t, _ := time.Parse(time.RFC3339, installedAtStr.String)
		state.InstalledAt = &t
	}
	if firstScanAtStr.Valid && firstScanAtStr.String != "" {
		t, _ := time.Parse(time.RFC3339, firstScanAtStr.String)
		state.FirstScanAt = &t
	}
	if nudgeSentAtStr.Valid && nudgeSentAtStr.String != "" {
		t, _ := time.Parse(time.RFC3339, nudgeSentAtStr.String)
		state.NudgeSentAt = &t
	}
	return state, nil
}

// CountPendingScans returns the number of scans awaiting review for an installation.
// Returns 0 on any error — never blocks rendering.
func (s *SQLiteStore) CountPendingScans(ctx context.Context, installationID int64) int {
	var n int
	s.db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM scan_results sc
		JOIN repositories r ON r.id = sc.repo_id
		WHERE r.installation_id = ?
		  AND sc.scan_kind = 'pr'
		  AND sc.status = 'pending'
		  AND sc.novel_count > 0
	`, installationID).Scan(&n) //nolint:errcheck
	return n
}

// GetBaseCapCache looks up cached base capability IDs for the given key.
// Returns (ids, true) on a cache hit, (nil, false) on a miss.
func (s *SQLiteStore) GetBaseCapCache(ctx context.Context, repoID int64, baseSHA, path, rulesHash string) ([]string, bool) {
	var raw string
	err := s.db.QueryRowContext(ctx,
		`SELECT cap_ids FROM base_cap_cache
		 WHERE repo_id=? AND base_sha=? AND path=? AND rules_hash=?`,
		repoID, baseSHA, path, rulesHash,
	).Scan(&raw)
	if err != nil {
		return nil, false
	}
	if raw == "" {
		return []string{}, true // hit: file has no capabilities
	}
	return strings.Split(raw, "\n"), true
}

// PutBaseCapCache stores a base capability ID set. Uses INSERT OR IGNORE so
// concurrent writes of the same key are harmless (content is immutable).
func (s *SQLiteStore) PutBaseCapCache(ctx context.Context, repoID int64, baseSHA, path, rulesHash string, capIDs []string) error {
	raw := strings.Join(capIDs, "\n")
	_, err := s.db.ExecContext(ctx,
		`INSERT OR IGNORE INTO base_cap_cache (repo_id, base_sha, path, rules_hash, cap_ids)
		 VALUES (?, ?, ?, ?, ?)`,
		repoID, baseSHA, path, rulesHash, raw,
	)
	return err
}

// PruneBaseCapCache deletes entries whose cached_at is older than maxAge.
// Called once at startup to keep the table bounded.
func (s *SQLiteStore) PruneBaseCapCache(ctx context.Context, maxAge time.Duration) error {
	cutoff := time.Now().UTC().Add(-maxAge)
	_, err := s.db.ExecContext(ctx,
		`DELETE FROM base_cap_cache WHERE cached_at < ?`,
		cutoff.Format("2006-01-02 15:04:05"),
	)
	return err
}

// GetCapabilityByID looks up a capability by its deterministic ID across all scan rows.
// When at is non-empty, only rows with commit_sha = at are searched.
// When at is empty, the most recent scan row containing the ID is used.
// Returns (nil, errs.ErrCapabilityNotFound) when no match exists.
func (s *SQLiteStore) GetCapabilityByID(ctx context.Context, capabilityID string, at string) (*contracts.Capability, error) {
	var query string
	var args []any
	if at != "" {
		query = `
			SELECT json_extract(c.value, '$')
			FROM scan_results sr, json_each(sr.capabilities_json) c
			WHERE json_extract(c.value, '$.id') = ?
			  AND sr.commit_sha = ?
			ORDER BY sr.scanned_at DESC
			LIMIT 1`
		args = []any{capabilityID, at}
	} else {
		query = `
			SELECT json_extract(c.value, '$')
			FROM scan_results sr, json_each(sr.capabilities_json) c
			WHERE json_extract(c.value, '$.id') = ?
			ORDER BY sr.scanned_at DESC
			LIMIT 1`
		args = []any{capabilityID}
	}

	var rawJSON string
	err := s.db.QueryRowContext(ctx, query, args...).Scan(&rawJSON)
	if err == sql.ErrNoRows {
		return nil, errs.ErrCapabilityNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("storage: GetCapabilityByID %s: %w", capabilityID, err)
	}

	var cap contracts.Capability
	if err := json.Unmarshal([]byte(rawJSON), &cap); err != nil {
		return nil, fmt.Errorf("storage: unmarshal capability %s: %w", capabilityID, err)
	}
	return &cap, nil
}

// --- Capability Review State (T-4b) ---

// PopulateCRS upserts capability_review_state from a full head scan.
// source is 'scan' for pipeline runs or 'init' for firstrun/tass-init.
// first_seen_at is set on INSERT only (first-writer-wins).
// last_seen_at, last_seen_sha, last_seen_source are always updated on conflict.
func (s *SQLiteStore) PopulateCRS(ctx context.Context, repoID int64, sha string, caps []contracts.Capability, source string) error {
	now := time.Now().UTC().Format(time.RFC3339)
	for _, cap := range caps {
		_, err := s.db.ExecContext(ctx, `
			INSERT INTO capability_review_state
				(repo_id, cap_id, first_seen_at, last_seen_at, last_seen_sha, source, last_seen_source)
			VALUES (?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(repo_id, cap_id) DO UPDATE SET
				last_seen_at     = excluded.last_seen_at,
				last_seen_sha    = excluded.last_seen_sha,
				last_seen_source = excluded.last_seen_source
		`, repoID, cap.ID, now, now, sha, source, source)
		if err != nil {
			return fmt.Errorf("storage: PopulateCRS cap %s: %w", cap.ID, err)
		}
	}
	return nil
}

// GetCRSByCaps returns CRS rows for the given capability IDs in a repo.
func (s *SQLiteStore) GetCRSByCaps(ctx context.Context, repoID int64, capIDs []string) (map[string]CRSRow, error) {
	if len(capIDs) == 0 {
		return map[string]CRSRow{}, nil
	}
	placeholders := make([]string, len(capIDs))
	args := make([]any, 0, 1+len(capIDs))
	args = append(args, repoID)
	for i, id := range capIDs {
		placeholders[i] = "?"
		args = append(args, id)
	}
	query := `SELECT repo_id, cap_id, first_seen_at, last_seen_at,
	                  COALESCE(last_seen_sha,''), source, last_seen_source
	           FROM capability_review_state
	           WHERE repo_id = ? AND cap_id IN (` + strings.Join(placeholders, ",") + `)`

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("storage: GetCRSByCaps: %w", err)
	}
	defer rows.Close()

	result := make(map[string]CRSRow, len(capIDs))
	for rows.Next() {
		var r CRSRow
		var firstAt, lastAt string
		if err := rows.Scan(&r.RepoID, &r.CapID, &firstAt, &lastAt, &r.LastSeenSHA, &r.Source, &r.LastSeenSource); err != nil {
			return nil, fmt.Errorf("storage: GetCRSByCaps scan: %w", err)
		}
		r.FirstSeenAt, _ = time.Parse(time.RFC3339, firstAt)
		r.LastSeenAt, _ = time.Parse(time.RFC3339, lastAt)
		result[r.CapID] = r
	}
	return result, rows.Err()
}

// GetRevertedPresentCaps returns caps whose manifest status is reverted and
// whose last_seen_at is after the revert decision. Only caps with
// last_seen_source != 'backfill' are returned (backfilled last_seen_at is unreliable).
func (s *SQLiteStore) GetRevertedPresentCaps(ctx context.Context, repoID int64) ([]CRSRow, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT crs.repo_id, crs.cap_id, crs.first_seen_at, crs.last_seen_at,
		       COALESCE(crs.last_seen_sha,''), crs.source, crs.last_seen_source
		FROM capability_review_state crs
		WHERE crs.repo_id = ?
		  AND crs.last_seen_source != 'backfill'
		  AND EXISTS (
		    SELECT 1 FROM verification_decisions vd
		    JOIN scan_results sr ON sr.id = vd.scan_id
		    WHERE sr.repo_id = crs.repo_id
		      AND vd.capability_id = crs.cap_id
		      AND vd.decision = 'revert'
		      AND vd.decided_at < crs.last_seen_at
		      AND (sr.pr_merged IS NULL OR sr.pr_merged = 1)
		  )
	`, repoID)
	if err != nil {
		return nil, fmt.Errorf("storage: GetRevertedPresentCaps: %w", err)
	}
	defer rows.Close()

	var result []CRSRow
	for rows.Next() {
		var r CRSRow
		var firstAt, lastAt string
		if err := rows.Scan(&r.RepoID, &r.CapID, &firstAt, &lastAt, &r.LastSeenSHA, &r.Source, &r.LastSeenSource); err != nil {
			return nil, fmt.Errorf("storage: GetRevertedPresentCaps scan: %w", err)
		}
		r.FirstSeenAt, _ = time.Parse(time.RFC3339, firstAt)
		r.LastSeenAt, _ = time.Parse(time.RFC3339, lastAt)
		result = append(result, r)
	}
	return result, rows.Err()
}

// GetUnreviewed returns the unreviewed aggregate for an installation.
func (s *SQLiteStore) GetUnreviewed(ctx context.Context, installationID int64) (*UnreviewedAggregate, error) {
	agg := &UnreviewedAggregate{
		GeneratedAt: time.Now().UTC(),
	}

	rows, err := s.db.QueryContext(ctx, `
		WITH scanned AS (
		    SELECT DISTINCT repo_id FROM scan_results WHERE repo_id IN (
		        SELECT id FROM repositories WHERE installation_id = ?
		    )
		),
		cap_state AS (
		    SELECT
		        crs.repo_id,
		        crs.cap_id,
		        crs.first_seen_at,
		        crs.last_seen_at,
		        crs.last_seen_source,
		        (SELECT MAX(vd.decided_at)
		         FROM verification_decisions vd
		         JOIN scan_results sr2 ON sr2.id = vd.scan_id
		         WHERE sr2.repo_id = crs.repo_id AND vd.capability_id = crs.cap_id
		           AND vd.decision = 'revert'
		           AND (sr2.pr_merged IS NULL OR sr2.pr_merged = 1)) AS revert_at,
		        (SELECT COUNT(*) FROM verification_decisions vd
		         JOIN scan_results sr2 ON sr2.id = vd.scan_id
		         WHERE sr2.repo_id = crs.repo_id AND vd.capability_id = crs.cap_id
		           AND (sr2.pr_merged IS NULL OR sr2.pr_merged = 1)) AS dec_count
		    FROM capability_review_state crs
		    WHERE crs.repo_id IN (SELECT repo_id FROM scanned)
		)
		SELECT
		    r.id,
		    r.full_name,
		    COALESCE(r.created_at, ''),
		    COALESCE(SUM(CASE WHEN cs.dec_count = 0 AND cs.revert_at IS NULL THEN 1 ELSE 0 END), 0),
		    COALESCE(CAST((julianday('now') - MIN(
		        CASE WHEN cs.dec_count = 0 AND cs.revert_at IS NULL
		             THEN julianday(cs.first_seen_at) END)) AS INTEGER), 0),
		    COALESCE(SUM(CASE WHEN cs.revert_at IS NOT NULL
		                          AND cs.last_seen_source != 'backfill'
		                          AND cs.last_seen_at > cs.revert_at
		                     THEN 1 ELSE 0 END), 0)
		FROM repositories r
		JOIN cap_state cs ON cs.repo_id = r.id
		WHERE r.installation_id = ?
		GROUP BY r.id, r.full_name, r.created_at
	`, installationID, installationID)
	if err != nil {
		return nil, fmt.Errorf("storage: GetUnreviewed: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var rs UnreviewedRepoSummary
		var createdAtStr string
		if err := rows.Scan(&rs.RepoID, &rs.FullName, &createdAtStr,
			&rs.UnreviewedCount, &rs.OldestUnreviewedDays, &rs.RevertedPresentCount); err != nil {
			return nil, fmt.Errorf("storage: GetUnreviewed scan: %w", err)
		}
		rs.TassInstalledAt, _ = time.Parse(time.RFC3339, createdAtStr)
		agg.Repos = append(agg.Repos, rs)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: GetUnreviewed rows: %w", err)
	}

	// Repos registered but never scanned. A repo with ANY baseline scan row
	// (pending, in_progress, or verified) is excluded here — it belongs in
	// BaselineInProgress or has completed the baseline flow (T-14b).
	pendingRows, err := s.db.QueryContext(ctx, `
		SELECT full_name FROM repositories r
		WHERE r.installation_id = ?
		  AND NOT EXISTS (
		      SELECT 1 FROM scan_results
		      WHERE repo_id = r.id
		        AND (scan_kind = 'pr' OR scan_kind = 'baseline')
		  )
		ORDER BY full_name
	`, installationID)
	if err != nil {
		return nil, fmt.Errorf("storage: GetUnreviewed pending: %w", err)
	}
	defer pendingRows.Close()
	for pendingRows.Next() {
		var name string
		if err := pendingRows.Scan(&name); err != nil {
			return nil, fmt.Errorf("storage: GetUnreviewed pending scan: %w", err)
		}
		agg.PendingInitialScan = append(agg.PendingInitialScan, name)
	}
	if err := pendingRows.Err(); err != nil {
		return nil, fmt.Errorf("storage: GetUnreviewed pending rows: %w", err)
	}

	// Repos with an in-progress baseline (T-14b).
	bipRows, err := s.db.QueryContext(ctx, `
		SELECT r.full_name FROM repositories r
		JOIN scan_results sr ON sr.repo_id = r.id
		WHERE r.installation_id = ?
		  AND sr.scan_kind = 'baseline'
		  AND sr.status = 'pending'
		  AND sr.last_progress_at IS NOT NULL
	`, installationID)
	if err != nil {
		return nil, fmt.Errorf("storage: GetUnreviewed baseline_in_progress: %w", err)
	}
	defer bipRows.Close()
	agg.BaselineInProgress = []string{}
	for bipRows.Next() {
		var name string
		if err := bipRows.Scan(&name); err != nil {
			return nil, fmt.Errorf("storage: GetUnreviewed baseline_in_progress scan: %w", err)
		}
		agg.BaselineInProgress = append(agg.BaselineInProgress, name)
	}
	return agg, bipRows.Err()
}

// --- T-14b: async baseline lifecycle ---

// ResetBaseline clears a repo's baseline scan row and its CRS baseline rows.
// Idempotent (no-op if nothing exists).
func (s *SQLiteStore) ResetBaseline(ctx context.Context, repoID int64) error {
	// Delete all baseline CRS rows (init + lockfile_introduction) first.
	// Both represent "pre-existing" analysis state that must be cleared on re-install.
	if _, err := s.db.ExecContext(ctx,
		`DELETE FROM capability_review_state WHERE repo_id = ? AND `+baselineSourcesSQL, repoID); err != nil {
		return fmt.Errorf("storage: ResetBaseline CRS %d: %w", repoID, err)
	}
	// Delete baseline scan row — cascades to scan_capability_ids and coverage_gaps.
	if _, err := s.db.ExecContext(ctx,
		`DELETE FROM scan_results WHERE repo_id = ? AND scan_kind = 'baseline'`, repoID); err != nil {
		return fmt.Errorf("storage: ResetBaseline scan %d: %w", repoID, err)
	}
	return nil
}

// ClaimBaseline atomically transitions a baseline scan from unclaimed-pending
// to claimed-in-progress. Returns true if this goroutine owns the baseline.
func (s *SQLiteStore) ClaimBaseline(ctx context.Context, scanID string) (bool, error) {
	res, err := s.db.ExecContext(ctx,
		`UPDATE scan_results SET last_progress_at = datetime('now')
		 WHERE id = ? AND status = 'pending' AND last_progress_at IS NULL`, scanID)
	if err != nil {
		return false, fmt.Errorf("storage: ClaimBaseline %s: %w", scanID, err)
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// BumpBaselineProgress updates last_progress_at to signal liveness.
// Returns false if the sweep reclaimed the row — goroutine must self-terminate.
func (s *SQLiteStore) BumpBaselineProgress(ctx context.Context, scanID string) (bool, error) {
	res, err := s.db.ExecContext(ctx,
		`UPDATE scan_results SET last_progress_at = datetime('now')
		 WHERE id = ? AND status = 'pending' AND last_progress_at IS NOT NULL`, scanID)
	if err != nil {
		return false, fmt.Errorf("storage: BumpBaselineProgress %s: %w", scanID, err)
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// SweepStaleBaselines finds baseline scans with no progress for staleSince duration,
// resets them, and returns the repo IDs needing restart.
func (s *SQLiteStore) SweepStaleBaselines(ctx context.Context, staleSince time.Duration) ([]int64, error) {
	// SQLite's datetime('now') stores "2006-01-02 15:04:05" (space, no timezone suffix).
	// RFC3339 uses 'T' and 'Z', which sorts after ' ' in ASCII, making every SQLite
	// datetime appear "less than" any RFC3339 cutoff. Use the matching format.
	cutoff := time.Now().UTC().Add(-staleSince).Format("2006-01-02 15:04:05")

	// SELECT the stale repo IDs first, then UPDATE. modernc.org/sqlite supports RETURNING
	// but this two-step approach is more portable and avoids any driver-specific issues.
	selectRows, err := s.db.QueryContext(ctx, `
		SELECT repo_id FROM scan_results
		WHERE scan_kind = 'baseline'
		  AND status = 'pending'
		  AND last_progress_at IS NOT NULL
		  AND last_progress_at < ?
	`, cutoff)
	if err != nil {
		return nil, fmt.Errorf("storage: SweepStaleBaselines select: %w", err)
	}
	var repoIDs []int64
	for selectRows.Next() {
		var id int64
		if err := selectRows.Scan(&id); err != nil {
			selectRows.Close()
			return nil, fmt.Errorf("storage: SweepStaleBaselines scan: %w", err)
		}
		repoIDs = append(repoIDs, id)
	}
	selectRows.Close()
	if err := selectRows.Err(); err != nil {
		return nil, fmt.Errorf("storage: SweepStaleBaselines rows: %w", err)
	}

	if len(repoIDs) == 0 {
		return nil, nil
	}

	// Reset the stale rows (last_progress_at = NULL → unclaimed-pending).
	// Uses the same cutoff so a concurrent BumpBaselineProgress on a row
	// that crossed the threshold between SELECT and UPDATE is not reset.
	if _, err := s.db.ExecContext(ctx, `
		UPDATE scan_results SET last_progress_at = NULL
		WHERE scan_kind = 'baseline'
		  AND status = 'pending'
		  AND last_progress_at IS NOT NULL
		  AND last_progress_at < ?
	`, cutoff); err != nil {
		return nil, fmt.Errorf("storage: SweepStaleBaselines update: %w", err)
	}

	return repoIDs, nil
}

// GetBaselineStatus returns the baseline status for a repo:
// "none" / "pending" / "in_progress" / "complete".
func (s *SQLiteStore) GetBaselineStatus(ctx context.Context, repoID int64) (string, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT status, last_progress_at FROM scan_results
		 WHERE repo_id = ? AND scan_kind = 'baseline'`, repoID)
	var status string
	var lastProgress sql.NullString
	err := row.Scan(&status, &lastProgress)
	if err == sql.ErrNoRows {
		return "none", nil
	}
	if err != nil {
		return "", fmt.Errorf("storage: GetBaselineStatus %d: %w", repoID, err)
	}
	if status == "verified" {
		return "complete", nil
	}
	if lastProgress.Valid && lastProgress.String != "" {
		return "in_progress", nil
	}
	return "pending", nil
}

// FinalizeBaseline writes the last cap ID batch + coverage gaps + status='verified'
// in a single transaction. Atomicity guarantee: no gap between data and status flip.
func (s *SQLiteStore) FinalizeBaseline(ctx context.Context, scanID string, capIDs []string, gaps []contracts.CoverageGap) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("storage: FinalizeBaseline begin: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck

	for _, id := range capIDs {
		if _, err := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO scan_capability_ids (scan_id, cap_id) VALUES (?, ?)`,
			scanID, id); err != nil {
			return fmt.Errorf("storage: FinalizeBaseline cap %s: %w", id, err)
		}
	}
	for _, g := range gaps {
		gapID := scanID + ":" + g.Path
		if _, err := tx.ExecContext(ctx,
			`INSERT OR REPLACE INTO coverage_gaps (id, scan_id, path, ref, reason, kind) VALUES (?,?,?,?,?,?)`,
			gapID, scanID, g.Path, g.Ref, g.Reason, string(g.Kind)); err != nil {
			return fmt.Errorf("storage: FinalizeBaseline gap %s: %w", g.Path, err)
		}
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE scan_results SET status = 'verified' WHERE id = ? AND status = 'pending'`,
		scanID); err != nil {
		return fmt.Errorf("storage: FinalizeBaseline flip: %w", err)
	}
	return tx.Commit()
}

// --- T-15: PR merge state and SQLite-derived known set ---

// UpdateScanMerged marks all scans for the given (repo, PR) as merged.
// Uses IS NOT 1 guard to avoid redundant writes.
func (s *SQLiteStore) UpdateScanMerged(ctx context.Context, repoID int64, prNumber int) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE scan_results SET pr_merged = 1
		 WHERE repo_id = ? AND pr_number = ? AND pr_merged IS NOT 1`,
		repoID, prNumber)
	if err != nil {
		return fmt.Errorf("storage: UpdateScanMerged repo %d pr %d: %w", repoID, prNumber, err)
	}
	return nil
}

// GetKnownCapIDs returns the set of capability IDs that TASS considers "known"
// for a repository: confirmed OR reverted decisions from merged PRs, UNION
// baseline CRS rows (baselineSourcesSQL). NULL pr_merged is treated as merged
// (legacy rows from before T-15).
func (s *SQLiteStore) GetKnownCapIDs(ctx context.Context, repoID int64) (map[string]struct{}, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT DISTINCT vd.capability_id
		FROM verification_decisions vd
		JOIN scan_results sr ON sr.id = vd.scan_id
		WHERE sr.repo_id = ? AND (sr.pr_merged IS NULL OR sr.pr_merged = 1)
		UNION
		SELECT cap_id
		FROM capability_review_state
		WHERE repo_id = ? AND `+baselineSourcesSQL+`
	`, repoID, repoID)
	if err != nil {
		return nil, fmt.Errorf("storage: GetKnownCapIDs repo %d: %w", repoID, err)
	}
	defer rows.Close()
	result := make(map[string]struct{})
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("storage: GetKnownCapIDs scan: %w", err)
		}
		result[id] = struct{}{}
	}
	return result, rows.Err()
}

// CRSSeedingNeeded checks whether the repo has scan history but no init CRS rows.
// This signals that T-15 one-time bootstrap is needed.
func (s *SQLiteStore) CRSSeedingNeeded(ctx context.Context, repoID int64) (hasScans bool, hasInitRows bool, err error) {
	var scanCount, initCount int
	if err = s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM scan_results WHERE repo_id = ?`, repoID).Scan(&scanCount); err != nil {
		return false, false, fmt.Errorf("storage: CRSSeedingNeeded scan count: %w", err)
	}
	// source='init' only — this answers "did firstrun run?" (a firstrun-event question),
	// NOT "is cap pre-existing?" (provenance). Widening to baselineSourcesSQL would
	// suppress T-15 seeding for repos that have lockfile_introduction rows but no init
	// rows, causing AST/direct-dep caps from the manifest to never be seeded.
	if err = s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM capability_review_state WHERE repo_id = ? AND source = 'init'`, repoID).Scan(&initCount); err != nil {
		return false, false, fmt.Errorf("storage: CRSSeedingNeeded init count: %w", err)
	}
	return scanCount > 0, initCount > 0, nil
}

// SeedCRSInit inserts capability entries into capability_review_state and
// capability_metadata with source='init'. Uses INSERT OR IGNORE so repeated
// calls are safe and existing rows from scan/backfill are preserved.
func (s *SQLiteStore) SeedCRSInit(ctx context.Context, repoID int64, entries []CRSSeedEntry, at time.Time) error {
	atStr := at.UTC().Format(time.RFC3339)
	for _, e := range entries {
		// Write CRS row (INSERT OR IGNORE — don't overwrite existing rows)
		if _, err := s.db.ExecContext(ctx, `
			INSERT OR IGNORE INTO capability_review_state
				(repo_id, cap_id, first_seen_at, last_seen_at, source, last_seen_source)
			VALUES (?, ?, ?, ?, 'init', 'init')
		`, repoID, e.CapID, atStr, atStr); err != nil {
			return fmt.Errorf("storage: SeedCRSInit CRS cap %s: %w", e.CapID, err)
		}
		// Write metadata row (INSERT OR IGNORE — don't overwrite scan/backfill rows)
		if _, err := s.db.ExecContext(ctx, `
			INSERT OR IGNORE INTO capability_metadata
				(repo_id, cap_id, name, category, detection_layer, confidence,
				 locations_json, metadata_source)
			VALUES (?, ?, ?, ?, ?, ?, ?, 'init')
		`, repoID, e.CapID, e.Name, string(e.Category), string(e.DetectionLayer),
			e.Confidence, e.LocationsJSON); err != nil {
			return fmt.Errorf("storage: SeedCRSInit meta cap %s: %w", e.CapID, err)
		}
	}
	return nil
}

// UpsertCapabilityMetadata writes metadata for each cap in caps.
// Identity fields (name, category, detection_layer) are first-writer-wins.
// Current-state fields (confidence, locations_json, last_seen_sha, metadata_source)
// are last-writer-wins.
// evidence_lapsed_at is cleared on conflict: if a cap is being re-analyzed (its
// metadata is being updated), the lockfile is present again and the lapse is resolved.
// GGG-2c: this ensures delete-then-restore cycles don't leave caps permanently lapsed.
func (s *SQLiteStore) UpsertCapabilityMetadata(ctx context.Context, repoID int64, caps []contracts.Capability, sha string, source string) error {
	for _, cap := range caps {
		locsJSON, err := json.Marshal(cap.Locations)
		if err != nil {
			locsJSON = []byte("[]")
		}
		if _, err := s.db.ExecContext(ctx, `
			INSERT INTO capability_metadata
				(repo_id, cap_id, name, category, detection_layer, confidence,
				 locations_json, last_seen_sha, metadata_source)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(repo_id, cap_id) DO UPDATE SET
				confidence         = excluded.confidence,
				locations_json     = excluded.locations_json,
				last_seen_sha      = excluded.last_seen_sha,
				metadata_source    = excluded.metadata_source,
				evidence_lapsed_at = NULL
		`, repoID, cap.ID, cap.Name, string(cap.Category), string(cap.Source),
			cap.Confidence, string(locsJSON), sha, source); err != nil {
			return fmt.Errorf("storage: UpsertCapabilityMetadata cap %s: %w", cap.ID, err)
		}
	}
	return nil
}

// GetCapabilityMetadata returns capability metadata rows for the given cap IDs in a repo.
func (s *SQLiteStore) GetCapabilityMetadata(ctx context.Context, repoID int64, capIDs []string) (map[string]CapabilityMeta, error) {
	if len(capIDs) == 0 {
		return map[string]CapabilityMeta{}, nil
	}
	placeholders := strings.Repeat("?,", len(capIDs))
	placeholders = placeholders[:len(placeholders)-1]
	args := []interface{}{repoID}
	for _, id := range capIDs {
		args = append(args, id)
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT cap_id, name, category, detection_layer, confidence,
		        COALESCE(locations_json,'[]'), COALESCE(last_seen_sha,''), metadata_source,
		        evidence_lapsed_at
		 FROM capability_metadata
		 WHERE repo_id = ? AND cap_id IN (`+placeholders+`)`, args...)
	if err != nil {
		return nil, fmt.Errorf("storage: GetCapabilityMetadata: %w", err)
	}
	defer rows.Close()
	result := make(map[string]CapabilityMeta, len(capIDs))
	for rows.Next() {
		var m CapabilityMeta
		var category, detLayer, locsJSON string
		var lapsedAt sql.NullString
		if err := rows.Scan(&m.CapID, &m.Name, &category, &detLayer,
			&m.Confidence, &locsJSON, &m.LastSeenSHA, &m.MetadataSource,
			&lapsedAt); err != nil {
			return nil, fmt.Errorf("storage: GetCapabilityMetadata scan: %w", err)
		}
		m.RepoID = repoID
		m.Category = contracts.CapCategory(category)
		m.DetectionLayer = contracts.DetectionLayer(detLayer)
		if err := json.Unmarshal([]byte(locsJSON), &m.Locations); err != nil {
			m.Locations = nil
		}
		if lapsedAt.Valid && lapsedAt.String != "" {
			t, _ := time.Parse(time.RFC3339, lapsedAt.String)
			m.EvidenceLapsedAt = &t
		}
		result[m.CapID] = m
	}
	return result, rows.Err()
}

// MarkEvidenceLapsed sets evidence_lapsed_at for all capability_metadata rows
// with the given cap ID prefix for a repo. Called when a lockfile is removed
// from a PR, signalling that transitive deps can no longer be verified present.
// Non-fatal: callers log the error and continue.
func (s *SQLiteStore) MarkEvidenceLapsed(ctx context.Context, repoID int64, capIDPrefix string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE capability_metadata
		SET evidence_lapsed_at = ?
		WHERE repo_id = ? AND cap_id LIKE ? || '%'
	`, at.UTC().Format(time.RFC3339), repoID, capIDPrefix)
	return err
}

// GetMergedDecisionsByRepo returns the latest decision per capability ID
// for all decisions from merged PRs in a repo. NULL pr_merged is treated as
// merged per T-15 policy. Returns full VerificationDecision structs so callers
// can access DecidedBy (authorized_by in CBOM) and DecidedAt (reverted_present check).
func (s *SQLiteStore) GetMergedDecisionsByRepo(ctx context.Context, repoID int64) (map[string]VerificationDecision, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT capability_id, decision, decided_by, decided_at FROM (
			SELECT vd.capability_id, vd.decision, vd.decided_by, vd.decided_at,
			       ROW_NUMBER() OVER (PARTITION BY vd.capability_id ORDER BY vd.decided_at DESC) AS rn
			FROM verification_decisions vd
			JOIN scan_results sr ON sr.id = vd.scan_id
			WHERE sr.repo_id = ? AND (sr.pr_merged IS NULL OR sr.pr_merged = 1)
		) WHERE rn = 1
	`, repoID)
	if err != nil {
		return nil, fmt.Errorf("storage: GetMergedDecisionsByRepo repo %d: %w", repoID, err)
	}
	defer rows.Close()
	result := make(map[string]VerificationDecision)
	for rows.Next() {
		var vd VerificationDecision
		var decStr, decidedAtStr string
		if err := rows.Scan(&vd.CapabilityID, &decStr, &vd.DecidedBy, &decidedAtStr); err != nil {
			return nil, fmt.Errorf("storage: GetMergedDecisionsByRepo scan: %w", err)
		}
		vd.Decision = contracts.VerificationDecision(decStr)
		vd.DecidedAt, _ = time.Parse(time.RFC3339, decidedAtStr)
		result[vd.CapabilityID] = vd
	}
	return result, rows.Err()
}

// SaveCoverageGaps persists coverage gaps alongside a scan record (OQ-7).
// Idempotent: existing rows with the same id are replaced.
func (s *SQLiteStore) SaveCoverageGaps(ctx context.Context, scanID string, gaps []contracts.CoverageGap) error {
	for i, g := range gaps {
		id := fmt.Sprintf("cg-%s-%d", scanID, i)
		_, err := s.db.ExecContext(ctx, `
			INSERT OR REPLACE INTO coverage_gaps (id, scan_id, path, ref, reason, kind)
			VALUES (?, ?, ?, ?, ?, ?)
		`, id, scanID, g.Path, g.Ref, g.Reason, string(g.Kind))
		if err != nil {
			return fmt.Errorf("storage: SaveCoverageGaps %s[%d]: %w", scanID, i, err)
		}
	}
	return nil
}

// GetCoverageGapsByLatestMergedScan returns coverage gaps from the most recent
// PR scan for the repo. Returns an empty (non-nil) slice when clean.
// Empty asserts "that scan was complete"; absent would be ambiguous (D-20).
// D-52/path-8: only scan_kind='pr' rows are considered here.
// BuildCBOM unions this with GetBaselineCoverageGaps to include firstrun gaps.
func (s *SQLiteStore) GetCoverageGapsByLatestMergedScan(ctx context.Context, repoID int64) ([]contracts.CoverageGap, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT cg.path, cg.ref, cg.reason, cg.kind
		FROM coverage_gaps cg
		WHERE cg.scan_id = (
			SELECT id FROM scan_results
			WHERE repo_id = ? AND (pr_merged IS NULL OR pr_merged = 1)
			  AND scan_kind = 'pr'
			ORDER BY scanned_at DESC
			LIMIT 1
		)
	`, repoID)
	if err != nil {
		return nil, fmt.Errorf("storage: GetCoverageGapsByLatestMergedScan repo %d: %w", repoID, err)
	}
	defer rows.Close()
	result := []contracts.CoverageGap{} // empty slice, not nil (D-20)
	for rows.Next() {
		var g contracts.CoverageGap
		var kind string
		if err := rows.Scan(&g.Path, &g.Ref, &g.Reason, &kind); err != nil {
			return nil, fmt.Errorf("storage: GetCoverageGapsByLatestMergedScan row: %w", err)
		}
		g.Kind = contracts.GapKind(kind)
		result = append(result, g)
	}
	return result, rows.Err()
}

// GetBaselineCoverageGaps returns coverage gaps from the repo's baseline scan
// (scan_kind='baseline'). BuildCBOM unions this with GetCoverageGapsByLatestMergedScan
// so the firstrun 60-file cap is always disclosed regardless of PR scan state (T-14a).
func (s *SQLiteStore) GetBaselineCoverageGaps(ctx context.Context, repoID int64) ([]contracts.CoverageGap, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT cg.path, cg.ref, cg.reason, cg.kind
		FROM coverage_gaps cg
		WHERE cg.scan_id = (
			SELECT id FROM scan_results
			WHERE repo_id = ? AND scan_kind = 'baseline'
			ORDER BY scanned_at DESC
			LIMIT 1
		)
	`, repoID)
	if err != nil {
		return nil, fmt.Errorf("storage: GetBaselineCoverageGaps repo %d: %w", repoID, err)
	}
	defer rows.Close()
	result := []contracts.CoverageGap{}
	for rows.Next() {
		var g contracts.CoverageGap
		var kind string
		if err := rows.Scan(&g.Path, &g.Ref, &g.Reason, &kind); err != nil {
			return nil, fmt.Errorf("storage: GetBaselineCoverageGaps row: %w", err)
		}
		g.Kind = contracts.GapKind(kind)
		result = append(result, g)
	}
	return result, rows.Err()
}

// SaveScanCapabilityIDs records which capability IDs appeared in a scan's diff set.
// Enables FF-2-compliant unreviewed_merged detection without reading capabilities_json.
func (s *SQLiteStore) SaveScanCapabilityIDs(ctx context.Context, scanID string, caps []contracts.Capability) error {
	for _, cap := range caps {
		_, err := s.db.ExecContext(ctx, `
			INSERT OR IGNORE INTO scan_capability_ids (scan_id, cap_id) VALUES (?, ?)
		`, scanID, cap.ID)
		if err != nil {
			return fmt.Errorf("storage: SaveScanCapabilityIDs %s cap %s: %w", scanID, cap.ID, err)
		}
	}
	return nil
}

// GetUnreviewedMergedCapIDs returns cap IDs from merged scans' diff sets that
// have no decision from any merged scan and are not CRS init-baselined.
// These are "unreviewed_merged" in the CBOM: shipped to production without review.
// Note: only covers scans recorded after migration 011 (scan_capability_ids backfill
// is not performed for historical scans).
func (s *SQLiteStore) GetUnreviewedMergedCapIDs(ctx context.Context, repoID int64) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT DISTINCT sci.cap_id
		FROM scan_capability_ids sci
		JOIN scan_results sr ON sr.id = sci.scan_id
		WHERE sr.repo_id = ?
		  AND (sr.pr_merged IS NULL OR sr.pr_merged = 1)
		  AND sr.scan_kind = 'pr'
		  AND sci.cap_id NOT IN (
		      SELECT DISTINCT vd.capability_id
		      FROM verification_decisions vd
		      JOIN scan_results sr2 ON sr2.id = vd.scan_id
		      WHERE sr2.repo_id = ?
		        AND (sr2.pr_merged IS NULL OR sr2.pr_merged = 1)
		  )
		  AND sci.cap_id NOT IN (
		      SELECT cap_id FROM capability_review_state
		      WHERE repo_id = ? AND `+baselineSourcesSQL+`
		  )
	`, repoID, repoID, repoID)
	if err != nil {
		return nil, fmt.Errorf("storage: GetUnreviewedMergedCapIDs repo %d: %w", repoID, err)
	}
	defer rows.Close()
	var result []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("storage: GetUnreviewedMergedCapIDs row: %w", err)
		}
		result = append(result, id)
	}
	return result, rows.Err()
}

// GetRepoFirstScan returns the earliest scanned_at timestamp for the repo, or nil if no scans.
func (s *SQLiteStore) GetRepoFirstScan(ctx context.Context, repoID int64) (*time.Time, error) {
	var ts sql.NullString
	err := s.db.QueryRowContext(ctx,
		`SELECT MIN(scanned_at) FROM scan_results WHERE repo_id = ?`, repoID,
	).Scan(&ts)
	if err != nil {
		return nil, fmt.Errorf("storage: GetRepoFirstScan repo %d: %w", repoID, err)
	}
	if !ts.Valid || ts.String == "" {
		return nil, nil
	}
	t, _ := time.Parse(time.RFC3339, ts.String)
	return &t, nil
}

// --- T-9 reconciliation ---

func (s *SQLiteStore) SaveReconciliationRun(ctx context.Context, run ReconciliationRun) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO reconciliation_runs
			(id, repo_id, run_at, log_file, observation_sha, parsed_records, unique_ips, run_by)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`, run.ID, run.RepoID, run.RunAt.UTC().Format(time.RFC3339),
		run.LogFile, run.ObservationSHA, run.ParsedRecords, run.UniqueIPs, run.RunBy)
	if err != nil {
		return fmt.Errorf("storage: SaveReconciliationRun %s: %w", run.ID, err)
	}
	return nil
}

func (s *SQLiteStore) SaveReconciliationFindings(ctx context.Context, findings []ReconciliationFinding) error {
	if len(findings) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("storage: SaveReconciliationFindings begin tx: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck
	stmt, err := tx.PrepareContext(ctx, `
		INSERT INTO reconciliation_findings
			(id, run_id, repo_id, finding_type, ip, hostname, port, hit_count,
			 dns_failed, cluster_key, matched_cap_id, matched_pattern, match_confidence)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`)
	if err != nil {
		return fmt.Errorf("storage: SaveReconciliationFindings prepare: %w", err)
	}
	defer stmt.Close()
	for _, f := range findings {
		dnsInt := 0
		if f.DNSFailed {
			dnsInt = 1
		}
		if _, err := stmt.ExecContext(ctx,
			f.ID, f.RunID, f.RepoID, f.FindingType, f.IP, f.Hostname, f.Port, f.HitCount,
			dnsInt, f.ClusterKey, f.MatchedCapID, f.MatchedPattern, f.MatchConfidence,
		); err != nil {
			return fmt.Errorf("storage: SaveReconciliationFindings insert %s: %w", f.ID, err)
		}
	}
	return tx.Commit()
}

func (s *SQLiteStore) GetLatestReconciliationRun(ctx context.Context, repoID int64) (*ReconciliationRun, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, repo_id, run_at, log_file, observation_sha, parsed_records, unique_ips, run_by
		FROM reconciliation_runs
		WHERE repo_id = ?
		ORDER BY run_at DESC
		LIMIT 1
	`, repoID)
	var run ReconciliationRun
	var runAt string
	err := row.Scan(&run.ID, &run.RepoID, &runAt, &run.LogFile,
		&run.ObservationSHA, &run.ParsedRecords, &run.UniqueIPs, &run.RunBy)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("storage: GetLatestReconciliationRun repo %d: %w", repoID, err)
	}
	run.RunAt, _ = time.Parse(time.RFC3339, runAt)
	return &run, nil
}

func (s *SQLiteStore) GetReconciliationFindings(ctx context.Context, runID string) ([]ReconciliationFinding, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, run_id, repo_id, finding_type, ip, hostname, port, hit_count,
		       dns_failed, cluster_key, matched_cap_id, matched_pattern, match_confidence
		FROM reconciliation_findings
		WHERE run_id = ?
		ORDER BY finding_type, COALESCE(NULLIF(hostname,''), ip), port
	`, runID)
	if err != nil {
		return nil, fmt.Errorf("storage: GetReconciliationFindings run %s: %w", runID, err)
	}
	defer rows.Close()
	var out []ReconciliationFinding
	for rows.Next() {
		var f ReconciliationFinding
		var dnsInt int
		if err := rows.Scan(&f.ID, &f.RunID, &f.RepoID, &f.FindingType,
			&f.IP, &f.Hostname, &f.Port, &f.HitCount,
			&dnsInt, &f.ClusterKey, &f.MatchedCapID, &f.MatchedPattern, &f.MatchConfidence,
		); err != nil {
			return nil, fmt.Errorf("storage: GetReconciliationFindings scan: %w", err)
		}
		f.DNSFailed = dnsInt == 1
		out = append(out, f)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) UpsertUnanalyzedEndpointState(ctx context.Context, state UnanalyzedEndpointState) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO unanalyzed_endpoint_state
			(id, repo_id, ip, port, cluster_key, first_seen_at, last_seen_at,
			 last_seen_run, disposed_known_set_sha, disposed_hit_count)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(repo_id, ip, port) DO UPDATE SET
			last_seen_at  = excluded.last_seen_at,
			last_seen_run = excluded.last_seen_run
	`, state.ID, state.RepoID, state.IP, state.Port, state.ClusterKey,
		state.FirstSeenAt.UTC().Format(time.RFC3339),
		state.LastSeenAt.UTC().Format(time.RFC3339),
		state.LastSeenRun,
		state.DisposedKnownSetSHA, state.DisposedHitCount)
	if err != nil {
		return fmt.Errorf("storage: UpsertUnanalyzedEndpointState %s: %w", state.ID, err)
	}
	return nil
}

func (s *SQLiteStore) GetUnanalyzedEndpointState(ctx context.Context, repoID int64, ip string, port int) (*UnanalyzedEndpointState, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, repo_id, ip, port, cluster_key, first_seen_at, last_seen_at,
		       last_seen_run, disposed_known_set_sha, disposed_hit_count
		FROM unanalyzed_endpoint_state
		WHERE repo_id = ? AND ip = ? AND port = ?
	`, repoID, ip, port)
	var st UnanalyzedEndpointState
	var firstAt, lastAt string
	err := row.Scan(&st.ID, &st.RepoID, &st.IP, &st.Port, &st.ClusterKey,
		&firstAt, &lastAt, &st.LastSeenRun,
		&st.DisposedKnownSetSHA, &st.DisposedHitCount)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("storage: GetUnanalyzedEndpointState %s:%d: %w", ip, port, err)
	}
	st.FirstSeenAt, _ = time.Parse(time.RFC3339, firstAt)
	st.LastSeenAt, _ = time.Parse(time.RFC3339, lastAt)
	return &st, nil
}

func (s *SQLiteStore) UpdateUnanalyzedEndpointDisposedAnchor(ctx context.Context, stateID string, knownSetSHA string, hitCount int) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE unanalyzed_endpoint_state
		SET disposed_known_set_sha = ?, disposed_hit_count = ?
		WHERE id = ?
	`, knownSetSHA, hitCount, stateID)
	if err != nil {
		return fmt.Errorf("storage: UpdateUnanalyzedEndpointDisposedAnchor %s: %w", stateID, err)
	}
	return nil
}

func (s *SQLiteStore) AppendUnanalyzedDisposition(ctx context.Context, d UnanalyzedDisposition) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO unanalyzed_dispositions
			(id, endpoint_state_id, repo_id, disposition, ticket_ref, note,
			 recorded_by, recorded_at, known_set_sha, hit_count_at_time)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, d.ID, d.EndpointStateID, d.RepoID, d.Disposition, d.TicketRef, d.Note,
		d.RecordedBy, d.RecordedAt.UTC().Format(time.RFC3339),
		d.KnownSetSHA, d.HitCountAtTime)
	if err != nil {
		return fmt.Errorf("storage: AppendUnanalyzedDisposition %s: %w", d.ID, err)
	}
	return nil
}

func (s *SQLiteStore) GetLatestUnanalyzedDisposition(ctx context.Context, endpointStateID string) (*UnanalyzedDisposition, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, endpoint_state_id, repo_id, disposition, ticket_ref, note,
		       recorded_by, recorded_at, known_set_sha, hit_count_at_time
		FROM unanalyzed_dispositions
		WHERE endpoint_state_id = ?
		ORDER BY recorded_at DESC
		LIMIT 1
	`, endpointStateID)
	return scanUnanalyzedDisposition(row)
}

func (s *SQLiteStore) GetUnanalyzedDispositions(ctx context.Context, endpointStateID string) ([]UnanalyzedDisposition, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, endpoint_state_id, repo_id, disposition, ticket_ref, note,
		       recorded_by, recorded_at, known_set_sha, hit_count_at_time
		FROM unanalyzed_dispositions
		WHERE endpoint_state_id = ?
		ORDER BY recorded_at DESC
	`, endpointStateID)
	if err != nil {
		return nil, fmt.Errorf("storage: GetUnanalyzedDispositions %s: %w", endpointStateID, err)
	}
	defer rows.Close()
	var out []UnanalyzedDisposition
	for rows.Next() {
		d, err := scanUnanalyzedDisposition(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *d)
	}
	return out, rows.Err()
}

// --- T-11: external findings SQLiteStore implementations ---

func (s *SQLiteStore) GetCapabilityLocations(ctx context.Context, repoID int64) ([]CapabilityLocation, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT cap_id, category, locations_json FROM capability_metadata WHERE repo_id = ? AND locations_json IS NOT NULL AND locations_json != '' AND locations_json != '[]'`,
		repoID)
	if err != nil {
		return nil, fmt.Errorf("storage: GetCapabilityLocations: %w", err)
	}
	defer rows.Close()

	var result []CapabilityLocation
	for rows.Next() {
		var capID, category, locsJSON string
		if err := rows.Scan(&capID, &category, &locsJSON); err != nil {
			return nil, fmt.Errorf("storage: GetCapabilityLocations scan: %w", err)
		}
		var locs []struct {
			File string `json:"file"`
			Line int    `json:"line"`
		}
		if err := json.Unmarshal([]byte(locsJSON), &locs); err != nil {
			continue // malformed JSON — skip, don't abort
		}
		for _, loc := range locs {
			if loc.File == "" {
				continue
			}
			result = append(result, CapabilityLocation{
				CapID:    capID,
				Category: category,
				File:     loc.File,
				Line:     loc.Line,
			})
		}
	}
	return result, rows.Err()
}

func (s *SQLiteStore) SaveIngestRun(ctx context.Context, run IngestRun) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO ingest_runs (id, repo_id, source, source_file_sha, parsed_count, matched_count, unmatched_count, no_hint_count, run_by, run_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		run.ID, run.RepoID, run.Source, run.SourceFileSHA,
		run.ParsedCount, run.MatchedCount, run.UnmatchedCount, run.NoHintCount,
		run.RunBy, run.RunAt.UTC().Format(time.RFC3339),
	)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint failed") {
			return fmt.Errorf("storage: SaveIngestRun: %w", errs.ErrDuplicateIngestSHA)
		}
		return fmt.Errorf("storage: SaveIngestRun: %w", err)
	}
	return nil
}

func (s *SQLiteStore) SaveExternalFindings(ctx context.Context, findings []ExternalFinding) error {
	if len(findings) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("storage: SaveExternalFindings begin tx: %w", err)
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()

	stmt, err := tx.PrepareContext(ctx,
		`INSERT INTO external_findings
		 (id, run_id, repo_id, source, source_file_sha, finding_id, title, file, line,
		  severity, confidence, category, cwe_id, description, exploit_scenario,
		  recommendation, snippet, symbol, bucket, matched_cap_id, match_confidence,
		  category_mismatch, ingested_at, ingested_by)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return fmt.Errorf("storage: SaveExternalFindings prepare: %w", err)
	}
	defer stmt.Close()

	for _, f := range findings {
		categoryMismatch := 0
		if f.CategoryMismatch {
			categoryMismatch = 1
		}
		if _, err = stmt.ExecContext(ctx,
			f.ID, f.RunID, f.RepoID, f.Source, f.SourceFileSHA,
			f.FindingID, f.Title, f.File, f.Line,
			f.Severity, f.Confidence, f.Category, nullString(f.CWEID),
			f.Description, f.ExploitScenario, f.Recommendation, f.Snippet, f.Symbol,
			f.Bucket, f.MatchedCapID, f.MatchConfidence,
			categoryMismatch,
			f.IngestedAt.UTC().Format(time.RFC3339), f.IngestedBy,
		); err != nil {
			return fmt.Errorf("storage: SaveExternalFindings insert %s: %w", f.FindingID, err)
		}
	}
	if err = tx.Commit(); err != nil {
		return fmt.Errorf("storage: SaveExternalFindings commit: %w", err)
	}
	return nil
}

func (s *SQLiteStore) GetExternalFindings(ctx context.Context, runID string) ([]ExternalFinding, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, run_id, repo_id, source, source_file_sha, finding_id, title, file, line,
		        severity, confidence, category, COALESCE(cwe_id,''), description, exploit_scenario,
		        recommendation, snippet, symbol, bucket, matched_cap_id, match_confidence,
		        category_mismatch, ingested_at, ingested_by
		 FROM external_findings WHERE run_id = ?
		 ORDER BY bucket, finding_id`,
		runID)
	if err != nil {
		return nil, fmt.Errorf("storage: GetExternalFindings: %w", err)
	}
	defer rows.Close()

	var result []ExternalFinding
	for rows.Next() {
		var f ExternalFinding
		var ingestedAt string
		var categoryMismatch int
		if err := rows.Scan(
			&f.ID, &f.RunID, &f.RepoID, &f.Source, &f.SourceFileSHA,
			&f.FindingID, &f.Title, &f.File, &f.Line,
			&f.Severity, &f.Confidence, &f.Category, &f.CWEID,
			&f.Description, &f.ExploitScenario, &f.Recommendation, &f.Snippet, &f.Symbol,
			&f.Bucket, &f.MatchedCapID, &f.MatchConfidence,
			&categoryMismatch, &ingestedAt, &f.IngestedBy,
		); err != nil {
			return nil, fmt.Errorf("storage: GetExternalFindings scan: %w", err)
		}
		f.CategoryMismatch = categoryMismatch != 0
		f.IngestedAt, _ = time.Parse(time.RFC3339, ingestedAt)
		result = append(result, f)
	}
	return result, rows.Err()
}

func (s *SQLiteStore) AppendExternalFindingDisposition(ctx context.Context, d ExternalFindingDisposition) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO external_finding_dispositions
		 (id, finding_id, repo_id, disposition, note, known_set_sha, hit_count_at_time, recorded_by, recorded_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		d.ID, d.FindingID, d.RepoID, d.Disposition, d.Note,
		d.KnownSetSHA, d.HitCountAtTime, d.RecordedBy,
		d.RecordedAt.UTC().Format(time.RFC3339),
	)
	if err != nil {
		return fmt.Errorf("storage: AppendExternalFindingDisposition: %w", err)
	}
	return nil
}

func (s *SQLiteStore) GetLatestExternalFindingDisposition(ctx context.Context, findingID string) (*ExternalFindingDisposition, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT id, finding_id, repo_id, disposition, note, known_set_sha, hit_count_at_time, recorded_by, recorded_at
		 FROM external_finding_dispositions
		 WHERE finding_id = ?
		 ORDER BY recorded_at DESC
		 LIMIT 1`,
		findingID)
	var d ExternalFindingDisposition
	var recordedAt string
	err := row.Scan(&d.ID, &d.FindingID, &d.RepoID, &d.Disposition, &d.Note,
		&d.KnownSetSHA, &d.HitCountAtTime, &d.RecordedBy, &recordedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("storage: GetLatestExternalFindingDisposition: %w", err)
	}
	d.RecordedAt, _ = time.Parse(time.RFC3339, recordedAt)
	return &d, nil
}

// nullString converts an empty string to a nil interface for nullable TEXT columns.
func nullString(s string) interface{} {
	if s == "" {
		return nil
	}
	return s
}

type dispositionScanner interface {
	Scan(dest ...any) error
}

func scanUnanalyzedDisposition(row dispositionScanner) (*UnanalyzedDisposition, error) {
	var d UnanalyzedDisposition
	var recordedAt string
	err := row.Scan(&d.ID, &d.EndpointStateID, &d.RepoID, &d.Disposition,
		&d.TicketRef, &d.Note, &d.RecordedBy, &recordedAt,
		&d.KnownSetSHA, &d.HitCountAtTime)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("storage: scan unanalyzed disposition: %w", err)
	}
	d.RecordedAt, _ = time.Parse(time.RFC3339, recordedAt)
	return &d, nil
}
