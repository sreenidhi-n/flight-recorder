package github_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	gh "github.com/tass-security/tass/internal/github"
	"github.com/tass-security/tass/internal/storage"
)

// --- minimal in-memory store for handler + verifier tests ---

type memStore struct {
	installations map[int64]storage.Installation
	repositories  map[int64]storage.Repository
	scans         map[string]storage.ScanResult
	decisions     map[string][]storage.VerificationDecision // scan_id → []decision
}

func newMemStore() *memStore {
	return &memStore{
		installations: make(map[int64]storage.Installation),
		repositories:  make(map[int64]storage.Repository),
		scans:         make(map[string]storage.ScanResult),
		decisions:     make(map[string][]storage.VerificationDecision),
	}
}

func (m *memStore) UpsertInstallation(_ context.Context, inst storage.Installation) error {
	m.installations[inst.ID] = inst
	return nil
}
func (m *memStore) GetInstallation(_ context.Context, id int64) (*storage.Installation, error) {
	if i, ok := m.installations[id]; ok {
		return &i, nil
	}
	return nil, nil
}
func (m *memStore) GetInstallationByLogin(_ context.Context, _ string) (*storage.Installation, error) {
	return nil, nil
}
func (m *memStore) UpsertRepository(_ context.Context, repo storage.Repository) error {
	m.repositories[repo.ID] = repo
	return nil
}
func (m *memStore) GetRepository(_ context.Context, id int64) (*storage.Repository, error) {
	if r, ok := m.repositories[id]; ok {
		return &r, nil
	}
	return nil, nil
}
func (m *memStore) FindRepoByName(_ context.Context, name string) (*storage.Repository, error) {
	for _, r := range m.repositories {
		if r.FullName == name {
			return &r, nil
		}
	}
	return nil, nil
}
func (m *memStore) GetRepositoryByFullName(_ context.Context, instID int64, name string) (*storage.Repository, error) {
	for _, r := range m.repositories {
		if r.InstallationID == instID && r.FullName == name {
			return &r, nil
		}
	}
	return nil, nil
}
func (m *memStore) ListRepositoriesByInstallation(_ context.Context, instID int64) ([]storage.Repository, error) {
	var out []storage.Repository
	for _, r := range m.repositories {
		if r.InstallationID == instID {
			out = append(out, r)
		}
	}
	return out, nil
}
func (m *memStore) UpdateManifestSHA(_ context.Context, id int64, sha string) error {
	if r, ok := m.repositories[id]; ok {
		r.ManifestSHA = sha
		m.repositories[id] = r
	}
	return nil
}
func (m *memStore) SaveScan(_ context.Context, scan storage.ScanResult) error {
	m.scans[scan.ID] = scan
	return nil
}
func (m *memStore) GetScan(_ context.Context, id string) (*storage.ScanResult, error) {
	if s, ok := m.scans[id]; ok {
		return &s, nil
	}
	return nil, nil
}
func (m *memStore) GetScansByRepo(_ context.Context, repoID int64, limit int) ([]storage.ScanResult, error) {
	var out []storage.ScanResult
	for _, s := range m.scans {
		if s.RepoID == repoID {
			out = append(out, s)
		}
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}
func (m *memStore) UpdateScanStatus(_ context.Context, id string, status storage.ScanStatus) error {
	if s, ok := m.scans[id]; ok {
		s.Status = status
		m.scans[id] = s
	}
	return nil
}
func (m *memStore) SaveDecision(_ context.Context, d storage.VerificationDecision) error {
	m.decisions[d.ScanID] = append(m.decisions[d.ScanID], d)
	return nil
}
func (m *memStore) GetDecisionsByScan(_ context.Context, scanID string) ([]storage.VerificationDecision, error) {
	return m.decisions[scanID], nil
}
func (m *memStore) GetStats(_ context.Context, _ int64) (*storage.RepoStats, error) { return nil, nil }
func (m *memStore) GetStatsByInstallation(_ context.Context, _ int64) (*storage.InstallationStats, error) {
	return nil, nil
}
func (m *memStore) GetRecentScans(_ context.Context, _ int64, _ int) ([]storage.RecentScan, error) {
	return nil, nil
}
func (m *memStore) GetRepoStatsByInstallation(_ context.Context, _ int64) ([]storage.RepoStatSummary, error) {
	return nil, nil
}
func (m *memStore) SaveManifestSnapshot(_ context.Context, _ storage.ManifestSnapshot) error {
	return nil
}
func (m *memStore) GetAuditTrail(_ context.Context, _ int64, _, _ time.Time) ([]storage.AuditEntry, error) {
	return nil, nil
}
func (m *memStore) GetManifestHistory(_ context.Context, _ int64, _ int) ([]storage.ManifestSnapshot, error) {
	return nil, nil
}
func (m *memStore) SaveAuditEvent(_ context.Context, _ storage.AuditEvent) error { return nil }
func (m *memStore) GetAuditEvents(_ context.Context, _ int64, _ string, _, _ int) ([]storage.AuditEvent, error) {
	return nil, nil
}
func (m *memStore) GetLastAuditHash(_ context.Context, _ int64) (string, error) { return "", nil }
func (m *memStore) GetAuditChainRows(_ context.Context, _ int64) ([]storage.AuditChainRow, error) {
	return nil, nil
}
func (m *memStore) GetConfirmedCapabilities(_ context.Context, _ int64, _ storage.ConfirmedCapabilityFilter) ([]storage.ConfirmedCapability, error) {
	return nil, nil
}
func (m *memStore) ListRepoNamesForInstallation(_ context.Context, _ int64) ([]string, error) {
	return nil, nil
}
func (m *memStore) SetInstallationMeta(_ context.Context, id int64, soloMode bool, installedAt time.Time) error {
	if i, ok := m.installations[id]; ok {
		i.InstalledAt = installedAt
		m.installations[id] = i
	}
	return nil
}
func (m *memStore) GetInstallationSoloMode(_ context.Context, id int64) (bool, error) {
	return false, nil
}
func (m *memStore) GetReviewCoverage(_ context.Context, _ int64) (int, int, error) {
	return 0, 0, nil
}
func (m *memStore) GetRubberStampRisk(_ context.Context, _ int64) (float64, error) {
	return 0, nil
}
func (m *memStore) GetManifestVersion(_ context.Context, _ int64) (int, string, time.Time, error) {
	return 0, "", time.Time{}, nil
}
func (m *memStore) GetDecisionHistory(_ context.Context, _ int64, _, _, _ string, _ int, _ time.Time, _ string) ([]storage.CapabilityDecisionRow, bool, error) {
	return nil, false, nil
}
func (m *memStore) SetFirstScanAt(_ context.Context, _ int64, _ time.Time) error { return nil }
func (m *memStore) SetColdStartNudgeSentAt(_ context.Context, _ int64, _ time.Time) error {
	return nil
}
func (m *memStore) GetOnboardingState(_ context.Context, _ int64) (storage.OnboardingState, error) {
	return storage.OnboardingState{}, nil
}
func (m *memStore) Close() error { return nil }

// --- helpers ---

func signPayload(t *testing.T, secret string, body []byte) string {
	t.Helper()
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func newHandlerWithCapture(t *testing.T) (*gh.Handler, *memStore, chan gh.ScanRequest) {
	t.Helper()
	app := newTestApp(t)
	store := newMemStore()
	received := make(chan gh.ScanRequest, 4)
	onScan := func(_ context.Context, req gh.ScanRequest) {
		received <- req
	}
	h := gh.NewHandler(app, store, onScan)
	return h, store, received
}

func postWebhook(t *testing.T, handler http.Handler, eventType string, payload any) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	sig := signPayload(t, "test-webhook-secret", body)

	req := httptest.NewRequest(http.MethodPost, "/webhooks/github", bytes.NewReader(body))
	req.Header.Set("X-GitHub-Event", eventType)
	req.Header.Set("X-GitHub-Delivery", "test-delivery-001")
	req.Header.Set("X-Hub-Signature-256", sig)
	req.Header.Set("Content-Type", "application/json")

	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	return rr
}

// --- tests ---

func TestHandler_RejectsInvalidSignature(t *testing.T) {
	h := gh.NewHandler(newTestApp(t), newMemStore(), nil)

	body := []byte(`{"action":"opened"}`)
	req := httptest.NewRequest(http.MethodPost, "/webhooks/github", bytes.NewReader(body))
	req.Header.Set("X-GitHub-Event", "pull_request")
	req.Header.Set("X-Hub-Signature-256", "sha256=badbadbad")

	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Errorf("expected 401, got %d", rr.Code)
	}
}

func TestHandler_RejectsNonPost(t *testing.T) {
	h := gh.NewHandler(newTestApp(t), newMemStore(), nil)
	req := httptest.NewRequest(http.MethodGet, "/webhooks/github", nil)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusMethodNotAllowed {
		t.Errorf("expected 405, got %d", rr.Code)
	}
}

func TestHandler_PullRequestOpened(t *testing.T) {
	h, _, received := newHandlerWithCapture(t)

	payload := map[string]any{
		"action": "opened",
		"number": 42,
		"pull_request": map[string]any{
			"number": 42,
			"head": map[string]any{
				"sha": "deadbeef",
				"ref": "feature/stripe",
				"repo": map[string]any{"id": 999, "full_name": "acme/app", "private": false},
			},
			"base": map[string]any{
				"sha": "cafebabe",
				"ref": "main",
				"repo": map[string]any{"id": 999, "full_name": "acme/app", "private": false},
			},
		},
		"repository": map[string]any{
			"id":             999,
			"full_name":      "acme/app",
			"private":        false,
			"default_branch": "main",
		},
		"installation": map[string]any{"id": 12345},
	}

	rr := postWebhook(t, h, "pull_request", payload)

	if rr.Code != http.StatusAccepted {
		t.Errorf("expected 202, got %d", rr.Code)
	}

	// Wait for the background goroutine to fire
	select {
	case req := <-received:
		if req.PRNumber != 42 {
			t.Errorf("PRNumber: got %d, want 42", req.PRNumber)
		}
		if req.HeadSHA != "deadbeef" {
			t.Errorf("HeadSHA: got %q, want deadbeef", req.HeadSHA)
		}
		if req.BaseSHA != "cafebabe" {
			t.Errorf("BaseSHA: got %q, want cafebabe", req.BaseSHA)
		}
		if req.RepoFullName != "acme/app" {
			t.Errorf("RepoFullName: got %q, want acme/app", req.RepoFullName)
		}
		if req.InstallationID != 12345 {
			t.Errorf("InstallationID: got %d, want 12345", req.InstallationID)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for scan request")
	}
}

func TestHandler_PullRequestSynchronize(t *testing.T) {
	h, _, received := newHandlerWithCapture(t)

	payload := map[string]any{
		"action": "synchronize",
		"number": 7,
		"pull_request": map[string]any{
			"number": 7,
			"head":   map[string]any{"sha": "aaa111", "ref": "feat/x", "repo": map[string]any{"id": 1, "full_name": "org/r"}},
			"base":   map[string]any{"sha": "bbb222", "ref": "main", "repo": map[string]any{"id": 1, "full_name": "org/r"}},
		},
		"repository": map[string]any{"id": 1, "full_name": "org/r", "private": false, "default_branch": "main"},
		"installation": map[string]any{"id": 55},
	}

	rr := postWebhook(t, h, "pull_request", payload)
	if rr.Code != http.StatusAccepted {
		t.Errorf("expected 202, got %d", rr.Code)
	}

	select {
	case req := <-received:
		if req.PRNumber != 7 {
			t.Errorf("PRNumber: got %d, want 7", req.PRNumber)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for scan request")
	}
}

func TestHandler_PullRequestClosed_Ignored(t *testing.T) {
	h, _, received := newHandlerWithCapture(t)

	payload := map[string]any{
		"action": "closed",
		"number": 1,
		"pull_request": map[string]any{
			"number": 1,
			"head":   map[string]any{"sha": "aaa", "ref": "feat", "repo": map[string]any{"id": 1, "full_name": "o/r"}},
			"base":   map[string]any{"sha": "bbb", "ref": "main", "repo": map[string]any{"id": 1, "full_name": "o/r"}},
		},
		"repository": map[string]any{"id": 1, "full_name": "o/r", "private": false, "default_branch": "main"},
	}

	rr := postWebhook(t, h, "pull_request", payload)
	if rr.Code != http.StatusAccepted {
		t.Errorf("expected 202, got %d", rr.Code)
	}

	// Must NOT trigger a scan
	select {
	case req := <-received:
		t.Errorf("expected no scan for closed PR, got %+v", req)
	case <-time.After(200 * time.Millisecond):
		// good — nothing fired
	}
}

func TestHandler_InstallationCreated(t *testing.T) {
	h, store, _ := newHandlerWithCapture(t)

	payload := map[string]any{
		"action": "created",
		"installation": map[string]any{
			"id": 99887,
			"account": map[string]any{
				"login": "some-org",
				"type":  "Organization",
			},
		},
	}

	rr := postWebhook(t, h, "installation", payload)
	if rr.Code != http.StatusAccepted {
		t.Errorf("expected 202, got %d", rr.Code)
	}

	// Give the goroutine time to store the installation
	time.Sleep(100 * time.Millisecond)

	inst, err := store.GetInstallation(context.Background(), 99887)
	if err != nil {
		t.Fatalf("get installation: %v", err)
	}
	if inst == nil {
		t.Fatal("expected installation to be stored, got nil")
	}
	if inst.AccountLogin != "some-org" {
		t.Errorf("AccountLogin: got %q, want some-org", inst.AccountLogin)
	}
	if inst.AccountType != "Organization" {
		t.Errorf("AccountType: got %q, want Organization", inst.AccountType)
	}
}

func TestHandler_UnknownEvent_Accepted(t *testing.T) {
	h := gh.NewHandler(newTestApp(t), newMemStore(), nil)
	payload := map[string]any{"zen": "Keep it logically awesome."}
	rr := postWebhook(t, h, "ping", payload)
	if rr.Code != http.StatusAccepted {
		t.Errorf("expected 202 for unknown event, got %d", rr.Code)
	}
}

// TestHandler_CheckRunRerequested verifies that a check_run.rerequested event
// re-triggers the scan pipeline without crashing (Phase 3 mock webhook verification).
func TestHandler_CheckRunRerequested(t *testing.T) {
	h, _, received := newHandlerWithCapture(t)

	payload := map[string]any{
		"action": "rerequested",
		"check_run": map[string]any{
			"id":       int64(789),
			"name":     "TASS: Capability Scanner",
			"head_sha": "feedcafe",
			"pull_requests": []map[string]any{
				{
					"number": 55,
					"head": map[string]any{
						"sha": "feedcafe",
						"ref": "feat/payments",
						"repo": map[string]any{
							"id":        111,
							"full_name": "acme/payments",
						},
					},
					"base": map[string]any{
						"sha": "aabbccdd",
						"ref": "main",
						"repo": map[string]any{
							"id":        111,
							"full_name": "acme/payments",
						},
					},
				},
			},
		},
		"repository": map[string]any{
			"id":             111,
			"full_name":      "acme/payments",
			"private":        false,
			"default_branch": "main",
		},
		"installation": map[string]any{"id": 42},
	}

	rr := postWebhook(t, h, "check_run", payload)
	if rr.Code != http.StatusAccepted {
		t.Errorf("expected 202, got %d", rr.Code)
	}

	// Pipeline must re-trigger for the associated PR.
	select {
	case req := <-received:
		if req.PRNumber != 55 {
			t.Errorf("PRNumber: got %d, want 55", req.PRNumber)
		}
		if req.HeadSHA != "feedcafe" {
			t.Errorf("HeadSHA: got %q, want feedcafe", req.HeadSHA)
		}
		if req.BaseSHA != "aabbccdd" {
			t.Errorf("BaseSHA: got %q, want aabbccdd", req.BaseSHA)
		}
		if req.RepoFullName != "acme/payments" {
			t.Errorf("RepoFullName: got %q, want acme/payments", req.RepoFullName)
		}
		if req.InstallationID != 42 {
			t.Errorf("InstallationID: got %d, want 42", req.InstallationID)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for scan request from check_run.rerequested")
	}
}

// TestHandler_CheckRunCreated_Ignored verifies that non-rerequested check_run
// actions do not trigger a scan.
func TestHandler_CheckRunCreated_Ignored(t *testing.T) {
	h, _, received := newHandlerWithCapture(t)

	payload := map[string]any{
		"action": "created",
		"check_run": map[string]any{
			"id":           int64(100),
			"head_sha":     "abc123",
			"pull_requests": []map[string]any{},
		},
		"repository": map[string]any{
			"id":        1,
			"full_name": "org/repo",
		},
	}

	rr := postWebhook(t, h, "check_run", payload)
	if rr.Code != http.StatusAccepted {
		t.Errorf("expected 202, got %d", rr.Code)
	}

	select {
	case req := <-received:
		t.Errorf("unexpected scan triggered for check_run.created: %+v", req)
	case <-time.After(200 * time.Millisecond):
		// good — nothing fired
	}
}

// TestHandler_CheckSuiteRequested verifies that a check_suite.requested event
// re-triggers the scan pipeline for the associated PR.
func TestHandler_CheckSuiteRequested(t *testing.T) {
	h, _, received := newHandlerWithCapture(t)

	payload := map[string]any{
		"action": "requested",
		"check_suite": map[string]any{
			"id":          int64(500),
			"head_branch": "feat/auth",
			"head_sha":    "1234abcd",
			"pull_requests": []map[string]any{
				{
					"number": 99,
					"head": map[string]any{
						"sha": "1234abcd",
						"ref": "feat/auth",
						"repo": map[string]any{
							"id":        222,
							"full_name": "corp/api",
						},
					},
					"base": map[string]any{
						"sha": "99998888",
						"ref": "main",
						"repo": map[string]any{
							"id":        222,
							"full_name": "corp/api",
						},
					},
				},
			},
		},
		"repository": map[string]any{
			"id":        222,
			"full_name": "corp/api",
		},
		"installation": map[string]any{"id": 77},
	}

	rr := postWebhook(t, h, "check_suite", payload)
	if rr.Code != http.StatusAccepted {
		t.Errorf("expected 202, got %d", rr.Code)
	}

	select {
	case req := <-received:
		if req.PRNumber != 99 {
			t.Errorf("PRNumber: got %d, want 99", req.PRNumber)
		}
		if req.HeadSHA != "1234abcd" {
			t.Errorf("HeadSHA: got %q, want 1234abcd", req.HeadSHA)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for scan request from check_suite.requested")
	}
}
