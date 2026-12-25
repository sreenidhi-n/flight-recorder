package github

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/tass-security/tass/internal/storage"
)

// ScanRequest is handed off to a background worker when a PR event arrives.
type ScanRequest struct {
	InstallationID int64
	RepoID         int64
	RepoFullName   string
	PRNumber   int
	HeadSHA    string
	BaseSHA    string
	HeadBranch string
	BaseBranch string
}

// ScanFunc is the callback invoked (in a goroutine) when a PR needs scanning.
// Injected at construction time so the webhook handler doesn't import scanner.
type ScanFunc func(ctx context.Context, req ScanRequest)

// Handler handles incoming GitHub webhooks.
type Handler struct {
	app          *App
	store        storage.Store
	onScan       ScanFunc
	firstRun     *FirstRunPipeline    // nil if not configured
	slashHandler *SlashCommandHandler // nil if not configured
	verifier     *Verifier            // nil if not configured; used for merge snapshots
}

// NewHandler constructs a webhook handler.
// onScan is called in a background goroutine for each PR event.
// firstRun is called in a background goroutine on installation.created.
// Pass nil for either to disable that feature.
func NewHandler(app *App, store storage.Store, onScan ScanFunc) *Handler {
	return &Handler{app: app, store: store, onScan: onScan}
}

// WithVerifier attaches a Verifier so the handler can build manifest snapshots
// when a PR merges with undecided caps (post-T-4 partial-review merges).
func (h *Handler) WithVerifier(v *Verifier) *Handler {
	h.verifier = v
	return h
}

// WithFirstRun attaches a FirstRunPipeline to the handler.
func (h *Handler) WithFirstRun(fr *FirstRunPipeline) *Handler {
	h.firstRun = fr
	return h
}

// WithSlashCommands attaches a SlashCommandHandler to the webhook handler.
func (h *Handler) WithSlashCommands(sc *SlashCommandHandler) *Handler {
	h.slashHandler = sc
	return h
}

// ServeHTTP is the HTTP handler for POST /webhooks/github.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// 1. Verify signature and read body
	body, err := h.app.ValidateWebhookSignature(r)
	if err != nil {
		slog.Warn("webhook: signature validation failed", "error", err, "remote", r.RemoteAddr)
		http.Error(w, "invalid signature", http.StatusUnauthorized)
		return
	}

	// 2. Dispatch by event type
	eventType := r.Header.Get("X-GitHub-Event")
	deliveryID := r.Header.Get("X-GitHub-Delivery")

	slog.Info("webhook: received event",
		"event", eventType,
		"delivery", deliveryID,
	)

	// Respond 202 immediately — GitHub's timeout is 10s and scans take longer.
	w.WriteHeader(http.StatusAccepted)

	// 3. Handle in background so we never time out GitHub
	go func() {
		ctx := context.Background()
		switch eventType {
		case "pull_request":
			h.handlePullRequest(ctx, body, deliveryID)
		case "installation":
			h.handleInstallation(ctx, body, deliveryID)
		case "issue_comment":
			h.handleIssueComment(ctx, body, deliveryID)
		case "check_run":
			h.handleCheckRun(ctx, body, deliveryID)
		case "check_suite":
			h.handleCheckSuite(ctx, body, deliveryID)
		default:
			slog.Debug("webhook: ignoring unhandled event type", "event", eventType)
		}
	}()
}

func (h *Handler) handlePullRequest(ctx context.Context, body []byte, deliveryID string) {
	var event PullRequestEvent
	if err := json.Unmarshal(body, &event); err != nil {
		slog.Error("webhook: parse pull_request event", "error", err, "delivery", deliveryID)
		return
	}

	switch event.Action {
	case "opened", "synchronize":
		// fall through to scan logic below

	case "closed":
		if event.PullRequest.Merged {
			if err := h.store.UpdateScanMerged(ctx, event.Repository.ID, event.Number); err != nil {
				slog.Error("webhook: mark PR merged", "repo", event.Repository.FullName,
					"pr", event.Number, "error", err)
			} else {
				slog.Info("webhook: PR merged — decisions promoted to known set",
					"repo", event.Repository.FullName, "pr", event.Number)
				// Synchronous — must run AFTER UpdateScanMerged commits so that
				// GetKnownCapIDs sees pr_merged=1 and routes decided caps through
				// branches 1/2 rather than branch 4. A goroutine here would race.
				if h.verifier != nil {
					h.verifier.BuildMergeSnapshot(ctx, event.Repository.ID, event.Number)
				}
			}
		}
		return

	default:
		slog.Debug("webhook: ignoring pull_request action", "action", event.Action)
		return
	}

	installationID := int64(0)
	if event.Installation != nil {
		installationID = event.Installation.ID
	}

	slog.Info("webhook: pull_request event",
		"action", event.Action,
		"repo", event.Repository.FullName,
		"pr", event.Number,
		"head_sha", event.PullRequest.Head.SHA,
		"base_sha", event.PullRequest.Base.SHA,
		"head_branch", event.PullRequest.Head.Ref,
		"base_branch", event.PullRequest.Base.Ref,
		"installation_id", installationID,
	)

	if h.onScan == nil {
		slog.Debug("webhook: no scan handler registered (Step 3.3 plumbing mode)")
		return
	}

	req := ScanRequest{
		InstallationID: installationID,
		RepoID:         event.Repository.ID,
		RepoFullName:   event.Repository.FullName,
		PRNumber:       event.Number,
		HeadSHA:        event.PullRequest.Head.SHA,
		BaseSHA:        event.PullRequest.Base.SHA,
		HeadBranch: event.PullRequest.Head.Ref,
		BaseBranch: event.PullRequest.Base.Ref,
	}
	h.onScan(ctx, req)
}

func (h *Handler) handleInstallation(ctx context.Context, body []byte, deliveryID string) {
	var event InstallationEvent
	if err := json.Unmarshal(body, &event); err != nil {
		slog.Error("webhook: parse installation event", "error", err, "delivery", deliveryID)
		return
	}

	switch event.Action {
	case "created":
		slog.Info("webhook: app installed",
			"installation_id", event.Installation.ID,
			"account", event.Installation.Account.Login,
			"type", event.Installation.Account.Type,
			"repos", len(event.Repositories),
		)
		inst := storage.Installation{
			ID:           event.Installation.ID,
			AccountLogin: event.Installation.Account.Login,
			AccountType:  event.Installation.Account.Type,
		}
		if err := h.store.UpsertInstallation(ctx, inst); err != nil {
			slog.Error("webhook: store installation", "error", err,
				"installation_id", event.Installation.ID)
		}

		// Detect solo installation (fail open — never block the install event).
		h.detectAndStoreSoloMode(ctx, event.Installation.ID, event.Repositories)

		if h.firstRun != nil && len(event.Repositories) > 0 {
			for _, repo := range event.Repositories {
				if err := h.firstRun.SetupRepo(ctx, event.Installation.ID, repo); err != nil {
					slog.Error("firstrun: setup repo", "repo", repo.FullName, "error", err)
					continue
				}
				h.firstRun.DispatchBaseline(event.Installation.ID, repo)
			}
		}

	case "deleted":
		slog.Info("webhook: app uninstalled",
			"installation_id", event.Installation.ID,
			"account", event.Installation.Account.Login,
		)
		// Mark inactive — we keep historical data but stop acting on this installation.
		// For v3.0 we simply log; a future step adds a soft-delete column.

	default:
		slog.Debug("webhook: ignoring installation action", "action", event.Action)
	}
}

func (h *Handler) handleIssueComment(ctx context.Context, body []byte, deliveryID string) {
	if h.slashHandler == nil {
		return
	}
	var event IssueCommentEvent
	if err := json.Unmarshal(body, &event); err != nil {
		slog.Error("webhook: parse issue_comment event", "error", err, "delivery", deliveryID)
		return
	}
	h.slashHandler.Handle(ctx, event)
}

// handleCheckRun responds to check_run.rerequested events by re-triggering the
// full scan pipeline for the associated pull request. This lets developers
// manually re-run TASS checks from the GitHub UI without pushing a new commit.
func (h *Handler) handleCheckRun(ctx context.Context, body []byte, deliveryID string) {
	var event CheckRunEvent
	if err := json.Unmarshal(body, &event); err != nil {
		slog.Error("webhook: parse check_run event", "error", err, "delivery", deliveryID)
		return
	}

	if event.Action != "rerequested" {
		slog.Debug("webhook: ignoring check_run action", "action", event.Action)
		return
	}
	if len(event.CheckRun.PullRequests) == 0 {
		slog.Warn("webhook: check_run rerequested but no PR associated", "delivery", deliveryID)
		return
	}

	installationID := int64(0)
	if event.Installation != nil {
		installationID = event.Installation.ID
	}

	pr := event.CheckRun.PullRequests[0]
	slog.Info("webhook: check_run rerequested — re-triggering scan",
		"repo", event.Repository.FullName,
		"pr", pr.Number,
		"head_sha", event.CheckRun.HeadSHA,
	)

	if h.onScan == nil {
		return
	}
	req := ScanRequest{
		InstallationID: installationID,
		RepoID:         event.Repository.ID,
		RepoFullName:   event.Repository.FullName,
		PRNumber:       pr.Number,
		HeadSHA:        event.CheckRun.HeadSHA,
		BaseSHA:        pr.Base.SHA,
		HeadBranch:     pr.Head.Ref,
		BaseBranch:     pr.Base.Ref,
	}
	h.onScan(ctx, req)
}

// handleCheckSuite responds to check_suite.requested events (e.g., when a new
// push triggers a suite) by re-running the scan for the associated PR.
func (h *Handler) handleCheckSuite(ctx context.Context, body []byte, deliveryID string) {
	var event CheckSuiteEvent
	if err := json.Unmarshal(body, &event); err != nil {
		slog.Error("webhook: parse check_suite event", "error", err, "delivery", deliveryID)
		return
	}

	if event.Action != "requested" && event.Action != "rerequested" {
		slog.Debug("webhook: ignoring check_suite action", "action", event.Action)
		return
	}
	if len(event.CheckSuite.PullRequests) == 0 {
		slog.Debug("webhook: check_suite has no associated PRs, skipping", "delivery", deliveryID)
		return
	}

	installationID := int64(0)
	if event.Installation != nil {
		installationID = event.Installation.ID
	}

	pr := event.CheckSuite.PullRequests[0]
	slog.Info("webhook: check_suite requested — re-triggering scan",
		"repo", event.Repository.FullName,
		"pr", pr.Number,
		"head_sha", event.CheckSuite.HeadSHA,
	)

	if h.onScan == nil {
		return
	}
	req := ScanRequest{
		InstallationID: installationID,
		RepoID:         event.Repository.ID,
		RepoFullName:   event.Repository.FullName,
		PRNumber:       pr.Number,
		HeadSHA:        event.CheckSuite.HeadSHA,
		BaseSHA:        pr.Base.SHA,
		HeadBranch:     pr.Head.Ref,
		BaseBranch:     pr.Base.Ref,
	}
	h.onScan(ctx, req)
}

// detectAndStoreSoloMode checks whether the installation is a solo developer
// and persists the result. Errors are logged and never propagate.
func (h *Handler) detectAndStoreSoloMode(ctx context.Context, installationID int64, repos []InstallationRepo) {
	if len(repos) == 0 {
		return
	}
	token, err := h.app.GetInstallationToken(ctx, installationID)
	if err != nil {
		slog.Warn("webhook: could not get installation token for solo detection",
			"installation_id", installationID, "error", err)
		return
	}

	client := &http.Client{}
	client.Transport = &bearerTransport{token: token, base: http.DefaultTransport}

	// Use the first repo to assess collaborator count.
	parts := strings.SplitN(repos[0].FullName, "/", 2)
	if len(parts) != 2 {
		return
	}
	solo, err := detectSoloInstallation(ctx, client, h.app.base(), parts[0], parts[1])
	if err != nil {
		slog.Warn("webhook: solo detection failed (treating as team)",
			"installation_id", installationID, "repo", repos[0].FullName, "error", err)
		return
	}

	if err := h.store.SetInstallationMeta(ctx, installationID, solo, time.Now()); err != nil {
		slog.Error("webhook: persist solo mode", "installation_id", installationID, "error", err)
	}
	slog.Info("webhook: solo mode detection complete",
		"installation_id", installationID, "solo", solo)
}

// bearerTransport injects an Authorization header on every request.
type bearerTransport struct {
	token string
	base  http.RoundTripper
}

func (t *bearerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r2 := r.Clone(r.Context())
	r2.Header.Set("Authorization", "Bearer "+t.token)
	return t.base.RoundTrip(r2)
}

// WebhookURL returns a formatted string describing where to point GitHub.
func WebhookURL(baseURL string) string {
	return fmt.Sprintf("%s/webhooks/github", baseURL)
}
