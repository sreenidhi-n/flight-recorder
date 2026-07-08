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
	"sort"
	"strings"
	"time"

	"github.com/tass-security/tass/pkg/contracts"
	_ "modernc.org/sqlite"
)

// sha256New is an alias so the helper functions below can reference the hash constructor
// without importing it a second time.
var sha256New = sha256.New

//go:embed migrations/*.sql
var migrationsFS embed.FS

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

	// Onboarding state — tracks installation lifecycle timestamps
	SetFirstScanAt(ctx context.Context, installationID int64, t time.Time) error
	SetColdStartNudgeSentAt(ctx context.Context, installationID int64, t time.Time) error
	GetOnboardingState(ctx context.Context, installationID int64) (OnboardingState, error)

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
	ReviewerEmail     string // GitHub login of the reviewer
	JustificationFull string
	ManifestVersion   int
	PRNumber          int
	ManifestDiffURL   string // GitHub URL to manifest/commit for this decision
}

// --- SQLiteStore ---

type SQLiteStore struct {
	db *sql.DB
}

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

// migrate runs all SQL files in migrations/ in lexicographic order.
func (s *SQLiteStore) migrate() error {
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
		data, err := migrationsFS.ReadFile("migrations/" + name)
		if err != nil {
			return fmt.Errorf("read migration %s: %w", name, err)
		}
		if _, err := s.db.Exec(string(data)); err != nil {
			return fmt.Errorf("run migration %s: %w", name, err)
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
			 check_run_id, comment_id)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, scan.ID, scan.RepoID, scan.InstallationID, scan.PRNumber, scan.HeadBranch,
		scan.CommitSHA, scan.BaseSHA,
		scan.ScannedAt.UTC(), scan.ScanDurationMS, string(capsJSON),
		scan.NovelCount, scan.Status, scan.CheckRunID, scan.CommentID)
	if err != nil {
		return fmt.Errorf("storage: save scan %s: %w", scan.ID, err)
	}
	return nil
}

func (s *SQLiteStore) GetScan(ctx context.Context, id string) (*ScanResult, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT sr.id, sr.repo_id, COALESCE(sr.installation_id,0), sr.pr_number, COALESCE(sr.head_branch,''),
		       sr.commit_sha, sr.base_sha, sr.scanned_at,
		       sr.scan_duration_ms, sr.capabilities_json, sr.novel_count, sr.status,
		       COALESCE(sr.check_run_id,0), COALESCE(sr.comment_id,0),
		       COALESCE(r.full_name,'')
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
		       COALESCE(r.full_name,'')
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
	var scannedAt, capsJSON, status string
	err := row.Scan(&sr.ID, &sr.RepoID, &sr.InstallationID, &sr.PRNumber, &sr.HeadBranch,
		&sr.CommitSHA, &sr.BaseSHA,
		&scannedAt, &sr.ScanDurationMS, &capsJSON, &sr.NovelCount, &status,
		&sr.CheckRunID, &sr.CommentID, &sr.FullName)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("storage: scan scan_result row: %w", err)
	}
	sr.ScannedAt, _ = time.Parse(time.RFC3339, scannedAt)
	sr.Status = ScanStatus(status)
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

func (s *SQLiteStore) GetStats(ctx context.Context, repoID int64) (*RepoStats, error) {
	stats := &RepoStats{
		RepoID:      repoID,
		ByDeveloper: make(map[string]DeveloperStats),
		ByCategory:  make(map[string]CategoryStats),
	}

	row := s.db.QueryRowContext(ctx, `
		SELECT COUNT(*), COALESCE(SUM(novel_count),0), COALESCE(AVG(scan_duration_ms),0)
		FROM scan_results WHERE repo_id = ?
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
		WHERE sr.repo_id = ?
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
		WHERE sr.repo_id = ?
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
		WHERE r.installation_id = ?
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
		SELECT 'decision', vd.decided_at, vd.scan_id, vd.capability_id, vd.decision, vd.decided_by, '', ''
		FROM verification_decisions vd
		JOIN scan_results sr ON sr.id = vd.scan_id
		WHERE sr.repo_id = ? AND vd.decided_at >= ? AND vd.decided_at <= ?

		UNION ALL

		SELECT 'manifest', mh.committed_at, '', '', '', '', mh.commit_sha, mh.committed_by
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
		if err := rows.Scan(&kind, &ts, &e.ScanID, &e.CapabilityID,
			&e.Decision, &e.DecidedBy, &e.CommitSHA, &e.CommittedBy); err != nil {
			return nil, fmt.Errorf("storage: scan audit row: %w", err)
		}
		e.Kind = AuditEventKind(kind)
		e.Timestamp, _ = time.Parse(time.RFC3339, ts)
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
				WHERE scan_id IN (SELECT id FROM scan_results WHERE repo_id = ?)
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
		WHERE scan_id IN (SELECT id FROM scan_results WHERE repo_id = ?)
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
			COALESCE(sr.commit_sha, '')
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
		if err := sqlRows.Scan(
			&row.DecisionID, &decidedAtStr, &row.CapabilityID, &row.Category,
			&row.Decision, &row.ReviewerEmail, &row.JustificationFull,
			&row.PRNumber, &fullName, &commitSHA,
		); err != nil {
			continue
		}
		row.DecidedAt, _ = time.Parse(time.RFC3339, decidedAtStr)
		if row.Decision == "confirm" {
			row.Decision = "confirmed"
		} else if row.Decision == "revert" {
			row.Decision = "reverted"
		}
		if fullName != "" && commitSHA != "" {
			row.ManifestDiffURL = "https://github.com/" + fullName + "/commit/" + commitSHA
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
