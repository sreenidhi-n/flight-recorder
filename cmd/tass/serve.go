package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/tass-security/tass/internal/auth"
	gh "github.com/tass-security/tass/internal/github"
	"github.com/tass-security/tass/internal/notifications"
	"github.com/tass-security/tass/internal/scanner"
	"github.com/tass-security/tass/internal/server"
	"github.com/tass-security/tass/internal/storage"
	"github.com/tass-security/tass/internal/ui"
)


func runServe(args []string) error {
	addr := ":8080"
	dbPath := "tass.db"

	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--addr":
			if i+1 >= len(args) {
				return fmt.Errorf("--addr requires a value")
			}
			i++
			addr = args[i]
		case "--db":
			if i+1 >= len(args) {
				return fmt.Errorf("--db requires a value")
			}
			i++
			dbPath = args[i]
		case "--help", "-h":
			fmt.Fprintf(os.Stderr, "Usage: tass serve [--addr :8080] [--db tass.db]\n\n")
			fmt.Fprintf(os.Stderr, "Environment variables required:\n")
			fmt.Fprintf(os.Stderr, "  TASS_GITHUB_APP_ID\n")
			fmt.Fprintf(os.Stderr, "  TASS_GITHUB_CLIENT_ID\n")
			fmt.Fprintf(os.Stderr, "  TASS_GITHUB_CLIENT_SECRET\n")
			fmt.Fprintf(os.Stderr, "  TASS_GITHUB_WEBHOOK_SECRET\n")
			fmt.Fprintf(os.Stderr, "  TASS_GITHUB_PRIVATE_KEY_PATH\n")
			fmt.Fprintf(os.Stderr, "  TASS_SESSION_SECRET      (32+ random bytes as hex or any string)\n")
			fmt.Fprintf(os.Stderr, "  TASS_BASE_URL            (e.g. https://app.tass.dev)\n")
			fmt.Fprintf(os.Stderr, "  TASS_GITHUB_APP_NAME     (optional GitHub App slug — enables \"+ Add repos\" on dashboard)\n")
			fmt.Fprintf(os.Stderr, "  TASS_IMPORT_TOKEN        (optional — enables POST /api/import for CLI hybrid export)\n")
			return nil
		}
	}

	// --- Storage ---
	slog.Info("serve: opening database", "path", dbPath)
	store, err := storage.Open(dbPath)
	if err != nil {
		return fmt.Errorf("serve: open storage: %w", err)
	}
	defer store.Close()

	// Prune stale base cap cache entries (J-1). Run once at startup; entries older
	// than 30 days are deleted. Non-fatal: a full cache is preferable to an abort.
	if pruneErr := store.PruneBaseCapCache(context.Background(), 30*24*time.Hour); pruneErr != nil {
		slog.Warn("serve: base cap cache prune failed (non-fatal)", "error", pruneErr)
	} else {
		slog.Info("serve: base cap cache pruned")
	}

	// Sweep stale in_progress baselines (T-14b). Any baseline with no progress
	// for 10+ minutes is assumed failed; reset to unclaimed-pending and re-dispatch.
	// Runs once at startup — the natural recovery point after a crash.
	var staleRepoIDs []int64
	if staleIDs, sweepErr := store.SweepStaleBaselines(context.Background(), 10*time.Minute); sweepErr != nil {
		slog.Warn("serve: stale baseline sweep failed (non-fatal)", "error", sweepErr)
	} else if len(staleIDs) > 0 {
		slog.Info("serve: found stale baselines to restart", "count", len(staleIDs))
		staleRepoIDs = staleIDs
	}

	// --- GitHub App ---
	cfg, err := gh.ConfigFromEnv()
	if err != nil {
		return fmt.Errorf("serve: github config: %w", err)
	}
	app, err := gh.NewApp(cfg)
	if err != nil {
		return fmt.Errorf("serve: github app: %w", err)
	}
	slog.Info("serve: github app loaded", "app_id", cfg.AppID)

	// --- Scanner (embedded rules — no rules/ dir needed on the server) ---
	astScanner, astErr := buildASTScanner("./rules")
	if astErr != nil {
		slog.Warn("serve: AST scanner unavailable, Layer 1 disabled", "error", astErr)
		astScanner = nil
	}
	sc := scanner.New(scanner.DefaultRegistry, astScanner)

	// --- Base URL & session secret ---
	baseURL := strings.TrimRight(os.Getenv("TASS_BASE_URL"), "/")
	if baseURL == "" {
		baseURL = "http://localhost" + addr
	}
	sessionSecret := os.Getenv("TASS_SESSION_SECRET")
	if sessionSecret == "" {
		slog.Warn("serve: TASS_SESSION_SECRET not set — using insecure default (set this in production!)")
		sessionSecret = "tass-dev-session-secret-change-me"
	}

	// --- Auth + RBAC ---
	sessions := auth.NewSessionStore(sessionSecret)
	oauthHandler := auth.NewOAuthHandler(auth.OAuthConfig{
		ClientID:     cfg.ClientID,
		ClientSecret: cfg.ClientSecret,
		BaseURL:      baseURL,
	}, sessions)

	// Cold-start nudge: fire once per installation after first login when no scan has run yet.
	nudgeDashboardURL := baseURL + "/dashboard"
	oauthHandler.OnLogin = func(login, email, token string) {
		inst, err := store.GetInstallationByLogin(context.Background(), login)
		if err != nil || inst == nil {
			return
		}
		state, err := store.GetOnboardingState(context.Background(), inst.ID)
		if err != nil || state.FirstScanAt != nil || state.NudgeSentAt != nil {
			return
		}
		smtpCfg := notifications.SMTPConfigFromEnv()
		if !smtpCfg.Configured() {
			return
		}
		if err := notifications.SendColdStartNudge(smtpCfg, login, email, nudgeDashboardURL); err != nil {
			slog.Warn("serve: cold-start nudge failed", "login", login, "error", err)
			return
		}
		_ = store.SetColdStartNudgeSentAt(context.Background(), inst.ID, time.Now().UTC())
	}
	rbacCache := auth.NewPermCache(5 * time.Minute)
	fetchPerm := auth.PermFetcher(func(ctx context.Context, token, owner, repo, login string) (string, error) {
		return app.GetCollaboratorPermission(ctx, token, owner, repo, login)
	})

	// --- Pipeline + Webhook handler ---
	pipeline := gh.NewPipeline(app, sc, store, baseURL)
	firstRun := gh.NewFirstRunPipeline(app, sc, store, baseURL)

	// Re-dispatch baselines that were stale at startup (T-14b sweep).
	for _, repoID := range staleRepoIDs {
		repo, err := store.GetRepository(context.Background(), repoID)
		if err != nil || repo == nil {
			slog.Warn("serve: stale baseline re-dispatch: repo not found", "repo_id", repoID)
			continue
		}
		inst := gh.InstallationRepo{ID: repo.ID, FullName: repo.FullName}
		firstRun.DispatchBaseline(repo.InstallationID, inst)
		slog.Info("serve: re-dispatched stale baseline", "repo", repo.FullName)
	}

	// --- Verification decision engine ---
	verifier := gh.NewVerifier(app, store, baseURL)

	// Slash command handler (RBAC-gated, wired into webhook).
	slashHandler := gh.NewSlashCommandHandler(app, store, verifier, rbacCache)
	webhookHandler := gh.NewHandler(app, store, pipeline.ScanFunc()).
		WithFirstRun(firstRun).
		WithSlashCommands(slashHandler).
		WithVerifier(verifier)

	verifyHandler := server.NewVerifyHandler(verifier)

	// --- Audit emitter (bridges storage.Store → audit.Storer for compliance handler) ---
	auditEmitter := server.NewAuditEmitter(store)

	// --- Stats + Audit + Policy + Import handlers ---
	statsHandler := server.NewStatsHandler(store)
	auditAPIHandler := server.NewAuditHandler(store)
	auditVerifyHandler := server.NewChainVerifyHandler(store)
	auditNDJSONHandler := server.NewAuditNDJSONHandler(store)
	policyAPIHandler := server.NewPolicyHandler(store)
	importAPIHandler := server.NewImportHandler(store, baseURL)
	runtimeVerifyHandler := server.NewRuntimeVerifyHandler()
	complianceHandler := server.NewComplianceHandler(store, version, auditEmitter, rbacCache, fetchPerm, sessions)
	auditGovAPIHandler := server.NewAuditGovernanceAPIHandler(store, version, rbacCache, fetchPerm, sessions)

	// --- UI handlers ---
	indexHandler := ui.NewIndexHandler(sessions, store)
	verifyPageHandler := ui.NewVerifyPageHandler(store, sessions, baseURL, rbacCache, fetchPerm)
	uiVerifyHandler := ui.NewUIVerifyHandler(verifier, store, sessions, baseURL, rbacCache, fetchPerm)
	dashboardHandler := ui.NewDashboardHandler(store, sessions, app, rbacCache, fetchPerm)
	repoDashboardHandler := ui.NewRepoDashboardHandler(store, sessions, rbacCache, fetchPerm)
	auditPageHandler := ui.NewAuditPageHandler(store, sessions, rbacCache, fetchPerm)
	graphHandler := ui.NewGraphPageHandler(store, sessions, rbacCache, fetchPerm)
	graphMitigationHandler := ui.NewGraphMitigationHandler(sessions)
	apiGraphHandler := ui.NewApiGraphHandler(store, sessions, rbacCache, fetchPerm)
	docsHandler := ui.NewDocsHandler(sessions)
	pendingListHandler := ui.NewPendingListHandler(store, sessions)
	setupHandler := ui.NewSetupHandler(store, sessions, firstRun)

	// --- HTTP server ---
	rawMux := server.BuildMux(server.Handlers{
		Webhook:       webhookHandler,
		APIVerify:     verifyHandler,
		UIVerify:      uiVerifyHandler,
		APIStats:      statsHandler,
		APIAudit:       auditAPIHandler,
		APIAuditVerify: auditVerifyHandler,
		APIAuditNDJSON: auditNDJSONHandler,
		APIPolicy:     policyAPIHandler,
		APIImport:        importAPIHandler,
		APIRuntimeVerify: runtimeVerifyHandler,
		Compliance:    complianceHandler,
		Index:         indexHandler,
		VerifyPage:    verifyPageHandler,
		Dashboard:     server.RequireAuthMiddleware(sessions, dashboardHandler),
		RepoDashboard: server.RequireAuthMiddleware(sessions, repoDashboardHandler),
		Audit:         server.RequireAuthMiddleware(sessions, auditPageHandler),
		AuditGovAPI:   server.RequireAuthMiddleware(sessions, auditGovAPIHandler),
		Graph:           server.RequireAuthMiddleware(sessions, graphHandler),
		GraphMitigation: server.RequireAuthMiddleware(sessions, graphMitigationHandler),
		APIGraph:        server.RequireAuthMiddleware(sessions, apiGraphHandler),
		APIFuzzStub:     server.NewFuzzStubHandler(store),
		APIMitigation:   server.NewMitigationHandler(store),
		APIUnreviewed:   server.RequireAuthMiddleware(sessions, server.NewUnreviewedHandler(store, sessions)),
		APICBOM:         server.RequireAuthMiddleware(sessions, server.NewCBOMHandler(store)),
		Docs:            docsHandler,
		PendingList:  server.RequireAuthMiddleware(sessions, pendingListHandler),
		Setup:         setupHandler,
		Static:        ui.StaticHandler(),
		OAuthStart:    http.HandlerFunc(oauthHandler.HandleStart),
		OAuthCallback: http.HandlerFunc(oauthHandler.HandleCallback),
		OAuthLogout:   http.HandlerFunc(oauthHandler.HandleLogout),
	})
	mux := server.LoggingMiddleware(rawMux)
	srv := server.New(addr, mux)

	// Graceful shutdown on SIGINT / SIGTERM
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)

	serverErr := make(chan error, 1)
	go func() { serverErr <- srv.Start() }()

	select {
	case err := <-serverErr:
		return fmt.Errorf("serve: server error: %w", err)
	case sig := <-quit:
		slog.Info("serve: received signal, shutting down", "signal", sig)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return srv.Shutdown(ctx)
	}
}
