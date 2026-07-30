package server

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/tass-security/tass/internal/audit"
	"github.com/tass-security/tass/internal/auth"
	"github.com/tass-security/tass/internal/compliance"
	"github.com/tass-security/tass/internal/storage"
	"github.com/tass-security/tass/internal/ui/templates"
)

// ComplianceHandler serves GET /compliance/:repo
//
//	Query params:
//	  framework  soc2 | iso27001 | nist80053 | all  (default: all)
//	  format     md | json | pdf                     (default: md)
//	  since      YYYY-MM-DD or RFC3339
//
// Admin role required (GitHub maintain/admin on the repository).
// audit.Emit("compliance_report_generated") is called BEFORE returning the report.
type ComplianceHandler struct {
	store     storage.Store
	version   string
	emitter   *audit.Emitter
	rbacCache *auth.PermCache
	fetchPerm auth.PermFetcher
	sessions  *auth.SessionStore
}

// NewComplianceHandler creates a ComplianceHandler.
func NewComplianceHandler(
	store storage.Store,
	version string,
	emitter *audit.Emitter,
	rbacCache *auth.PermCache,
	fetchPerm auth.PermFetcher,
	sessions *auth.SessionStore,
) *ComplianceHandler {
	return &ComplianceHandler{
		store:     store,
		version:   version,
		emitter:   emitter,
		rbacCache: rbacCache,
		fetchPerm: fetchPerm,
		sessions:  sessions,
	}
}

func (h *ComplianceHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	sess := auth.SessionFromStore(h.sessions, r)
	if sess == nil {
		http.Redirect(w, r, "/auth/github?return_to="+r.URL.RequestURI(), http.StatusFound)
		return
	}

	ctx := r.Context()

	// Resolve installation once — used for all-repos report and nav.
	inst, _ := h.store.GetInstallationByLogin(ctx, sess.GitHubLogin)

	var allRepoNames []string
	var pendingCount int
	if inst != nil {
		if repos, err := h.store.ListRepositoriesByInstallation(ctx, inst.ID); err == nil {
			allRepoNames = make([]string, len(repos))
			for i, rp := range repos {
				allRepoNames[i] = rp.FullName
			}
		}
		pendingCount = h.store.CountPendingScans(ctx, inst.ID)
	}

	nav := templates.NavData{
		Login:        sess.GitHubLogin,
		Avatar:       sess.AvatarURL,
		CurrentPage:  "compliance",
		PendingCount: pendingCount,
	}

	framework := r.URL.Query().Get("framework")
	if framework == "" {
		framework = "all"
	}
	since := r.URL.Query().Get("since")
	format := r.URL.Query().Get("format")

	repoFullName := strings.TrimPrefix(r.URL.Path, "/compliance/")
	repoFullName = strings.TrimRight(repoFullName, "/")

	gen := compliance.NewGenerator(h.store, h.version)

	// No repo in path — selector landing page OR all-repos report (view=all).
	if repoFullName == "" || !strings.Contains(repoFullName, "/") {
		if r.URL.Query().Get("view") == "all" && inst != nil {
			// All-repositories merged report.
			report, genErr := gen.GenerateForInstallation(ctx, inst.ID, framework, nil)
			chainBroken := errors.Is(genErr, compliance.ErrChainBroken)
			if genErr != nil && !chainBroken {
				http.Error(w, fmt.Sprintf("generate report: %v", genErr), http.StatusInternalServerError)
				return
			}
			_ = h.emitter.Emit(ctx, audit.ActionComplianceReportGenerated, "_all", nil, map[string]string{
				"framework":    framework,
				"format":       format,
				"chain_intact": fmt.Sprintf("%v", !chainBroken),
				"report_hash":  report.ReportHash,
			})
			status := http.StatusOK
			if chainBroken {
				status = http.StatusMultiStatus
				w.Header().Set("X-TASS-Chain-Integrity", "broken")
			}
			h.serveReport(w, r, report, "", allRepoNames, nav, framework, since, format, status)
			return
		}

		// Selector landing page.
		pageData := templates.CompliancePageData{
			Nav:      nav,
			Login:    sess.GitHubLogin,
			Avatar:   sess.AvatarURL,
			AllRepos: allRepoNames,
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_ = templates.CompliancePage(pageData).Render(ctx, w)
		return
	}

	// Single-repository view — RBAC: Admin role required.
	parts := strings.SplitN(repoFullName, "/", 2)
	if _, ok := auth.EnforceInHandler(w, r, sess.GitHubLogin, sess.AccessToken,
		parts[0], parts[1], auth.RoleAdmin, h.rbacCache, h.fetchPerm); !ok {
		return
	}

	report, genErr := gen.Generate(ctx, repoFullName, framework, nil)
	chainBroken := errors.Is(genErr, compliance.ErrChainBroken)
	if genErr != nil && !chainBroken {
		http.Error(w, fmt.Sprintf("generate report: %v", genErr), http.StatusInternalServerError)
		return
	}

	_ = h.emitter.Emit(ctx, audit.ActionComplianceReportGenerated, repoFullName, nil, map[string]string{
		"framework":    framework,
		"format":       format,
		"chain_intact": fmt.Sprintf("%v", !chainBroken),
		"report_hash":  report.ReportHash,
	})

	status := http.StatusOK
	if chainBroken {
		status = http.StatusMultiStatus
		w.Header().Set("X-TASS-Chain-Integrity", "broken")
	}

	h.serveReport(w, r, report, repoFullName, allRepoNames, nav, framework, since, format, status)
}

func (h *ComplianceHandler) serveReport(
	w http.ResponseWriter, r *http.Request,
	report *compliance.Report,
	repoFullName string,
	allRepoNames []string,
	nav templates.NavData,
	framework, since, format string,
	status int,
) {
	filenameSlug := "all-repositories"
	if repoFullName != "" {
		filenameSlug = strings.ReplaceAll(repoFullName, "/", "-")
	}

	switch format {
	case "json":
		body, err := report.ToJSON()
		if err != nil {
			http.Error(w, fmt.Sprintf("render json: %v", err), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write(body)

	case "pdf":
		body, err := report.ToPDF()
		if err != nil {
			http.Error(w, fmt.Sprintf("render pdf: %v", err), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/pdf")
		w.Header().Set("Content-Disposition",
			fmt.Sprintf(`attachment; filename="tass-compliance-%s.pdf"`, filenameSlug))
		w.WriteHeader(status)
		_, _ = w.Write(body)

	case "md":
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.Header().Set("Content-Disposition",
			fmt.Sprintf(`attachment; filename="tass-compliance-%s.md"`, filenameSlug))
		w.WriteHeader(status)
		_, _ = w.Write([]byte(report.ToMarkdown()))

	default:
		pageData := templates.CompliancePageData{
			Nav:       nav,
			Login:     nav.Login,
			Avatar:    nav.Avatar,
			Report:    report,
			RepoName:  repoFullName,
			AllRepos:  allRepoNames,
			Framework: framework,
			Since:     since,
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(status)
		_ = templates.CompliancePage(pageData).Render(r.Context(), w)
	}
}
