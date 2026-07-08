package server

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/tass-security/tass/internal/auth"
	"github.com/tass-security/tass/internal/compliance"
	"github.com/tass-security/tass/internal/storage"
	"github.com/tass-security/tass/internal/ui/templates"
)

// AuditGovernanceAPIHandler serves the JSON/HTMX sub-routes for the audit page:
//
//	GET  /api/audit/{owner}/{repo}/history       → HTMX "load more" rows
//	POST /api/audit/{owner}/{repo}/export        → PDF download
//	GET  /api/audit/{owner}/{repo}/decision/{id}/detail → expansion row partial
type AuditGovernanceAPIHandler struct {
	store     storage.Store
	version   string
	rbacCache *auth.PermCache
	fetchPerm auth.PermFetcher
	sessions  *auth.SessionStore
}

func NewAuditGovernanceAPIHandler(
	store storage.Store,
	version string,
	rbacCache *auth.PermCache,
	fetchPerm auth.PermFetcher,
	sessions *auth.SessionStore,
) *AuditGovernanceAPIHandler {
	return &AuditGovernanceAPIHandler{
		store:     store,
		version:   version,
		rbacCache: rbacCache,
		fetchPerm: fetchPerm,
		sessions:  sessions,
	}
}

func (h *AuditGovernanceAPIHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Path format: /api/audit/{owner}/{repo}/...
	// Trim leading prefix to get the repo + sub-route
	trimmed := strings.TrimPrefix(r.URL.Path, "/api/audit/")

	// Detect sub-route by suffix
	switch {
	case strings.HasSuffix(trimmed, "/history"):
		repoName := strings.TrimSuffix(trimmed, "/history")
		h.handleHistory(w, r, repoName)
	case strings.HasSuffix(trimmed, "/export"):
		repoName := strings.TrimSuffix(trimmed, "/export")
		h.handleExportPDF(w, r, repoName)
	case strings.Contains(trimmed, "/decision/") && strings.HasSuffix(trimmed, "/detail"):
		// /owner/repo/decision/{id}/detail
		parts := strings.SplitN(trimmed, "/decision/", 2)
		if len(parts) == 2 {
			repoName := parts[0]
			decisionID := strings.TrimSuffix(parts[1], "/detail")
			h.handleDecisionDetail(w, r, repoName, decisionID)
		} else {
			http.NotFound(w, r)
		}
	default:
		http.NotFound(w, r)
	}
}

func (h *AuditGovernanceAPIHandler) handleHistory(w http.ResponseWriter, r *http.Request, repoName string) {
	sess := auth.SessionFromStore(h.sessions, r)
	if sess == nil {
		http.Error(w, "authentication required", http.StatusUnauthorized)
		return
	}

	repo, _ := h.store.FindRepoByName(r.Context(), repoName)
	if repo == nil {
		http.Error(w, "repository not found", http.StatusNotFound)
		return
	}

	if h.rbacCache != nil && h.fetchPerm != nil {
		parts := strings.SplitN(repo.FullName, "/", 2)
		if len(parts) == 2 {
			if _, err := h.rbacCache.Enforce(r.Context(), sess.GitHubLogin, sess.AccessToken,
				parts[0], parts[1], auth.RoleAdmin, h.fetchPerm); err != nil {
				http.Error(w, "admin access required", http.StatusForbidden)
				return
			}
		}
	}

	q := r.URL.Query()
	devFilter := q.Get("developer")
	catFilter := q.Get("category")
	decFilter := q.Get("decision")

	var cursorTime time.Time
	var cursorID string
	if ct := q.Get("cursor_time"); ct != "" {
		cursorTime, _ = time.Parse(time.RFC3339, ct)
	}
	cursorID = q.Get("cursor_id")

	const limit = 50
	rows, _, _ := h.store.GetDecisionHistory(r.Context(), repo.ID,
		devFilter, catFilter, decFilter, limit, cursorTime, cursorID)

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = templates.AuditDecisionRows(rows, repoName).Render(r.Context(), w)
}

func (h *AuditGovernanceAPIHandler) handleExportPDF(w http.ResponseWriter, r *http.Request, repoName string) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	sess := auth.SessionFromStore(h.sessions, r)
	if sess == nil {
		http.Error(w, "authentication required", http.StatusUnauthorized)
		return
	}

	repo, _ := h.store.FindRepoByName(r.Context(), repoName)
	if repo == nil {
		http.Error(w, "repository not found", http.StatusNotFound)
		return
	}

	if h.rbacCache != nil && h.fetchPerm != nil {
		parts := strings.SplitN(repo.FullName, "/", 2)
		if len(parts) == 2 {
			if _, err := h.rbacCache.Enforce(r.Context(), sess.GitHubLogin, sess.AccessToken,
				parts[0], parts[1], auth.RoleAdmin, h.fetchPerm); err != nil {
				http.Error(w, "admin access required", http.StatusForbidden)
				return
			}
		}
	}

	gen := compliance.NewGenerator(h.store, h.version)
	report, genErr := gen.Generate(r.Context(), repoName, "all", nil)
	if genErr != nil && !errors.Is(genErr, compliance.ErrChainBroken) {
		http.Error(w, fmt.Sprintf("generate report: %v", genErr), http.StatusInternalServerError)
		return
	}

	pdf, err := report.ToPDF()
	if err != nil {
		http.Error(w, fmt.Sprintf("render pdf: %v", err), http.StatusInternalServerError)
		return
	}

	date := time.Now().UTC().Format("2006-01-02")
	safeName := strings.ReplaceAll(repoName, "/", "-")
	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Content-Disposition",
		fmt.Sprintf(`attachment; filename="tass-audit-%s-%s.pdf"`, safeName, date))
	_, _ = w.Write(pdf)
}

func (h *AuditGovernanceAPIHandler) handleDecisionDetail(w http.ResponseWriter, r *http.Request, repoName, decisionID string) {
	sess := auth.SessionFromStore(h.sessions, r)
	if sess == nil {
		http.Error(w, "authentication required", http.StatusUnauthorized)
		return
	}

	repo, _ := h.store.FindRepoByName(r.Context(), repoName)
	if repo == nil {
		http.Error(w, "repository not found", http.StatusNotFound)
		return
	}

	if h.rbacCache != nil && h.fetchPerm != nil {
		parts := strings.SplitN(repo.FullName, "/", 2)
		if len(parts) == 2 {
			if _, err := h.rbacCache.Enforce(r.Context(), sess.GitHubLogin, sess.AccessToken,
				parts[0], parts[1], auth.RoleAdmin, h.fetchPerm); err != nil {
				http.Error(w, "admin access required", http.StatusForbidden)
				return
			}
		}
	}

	// Fetch the specific decision by scanning history for matching ID
	rows, _, _ := h.store.GetDecisionHistory(r.Context(), repo.ID, "", "", "", 200, time.Time{}, "")
	var found storage.CapabilityDecisionRow
	for _, row := range rows {
		if row.DecisionID == decisionID {
			found = row
			break
		}
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = templates.AuditDecisionDetail(found).Render(r.Context(), w)
}

