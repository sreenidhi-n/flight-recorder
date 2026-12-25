package server

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/tass-security/tass/internal/auth"
	"github.com/tass-security/tass/internal/storage"
)

// UnreviewedHandler serves GET /api/v1/unreviewed.
// Returns per-repo unreviewed capability counts for the authenticated installation.
// Only repos with at least one completed scan are included.
// Repos registered but never scanned appear in pending_initial_scan.
type UnreviewedHandler struct {
	store    storage.Store
	sessions *auth.SessionStore
}

// NewUnreviewedHandler constructs an UnreviewedHandler.
func NewUnreviewedHandler(store storage.Store, sessions *auth.SessionStore) *UnreviewedHandler {
	return &UnreviewedHandler{store: store, sessions: sessions}
}

func (h *UnreviewedHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	sess := auth.SessionFromStore(h.sessions, r)
	if sess == nil {
		http.Error(w, "authentication required", http.StatusUnauthorized)
		return
	}

	ctx := r.Context()
	inst, err := h.store.GetInstallationByLogin(ctx, sess.GitHubLogin)
	if err != nil || inst == nil {
		http.Error(w, "installation not found", http.StatusNotFound)
		return
	}

	agg, err := h.store.GetUnreviewed(ctx, inst.ID)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	type repoRow struct {
		Repo                 string `json:"repo"`
		TassSince            string `json:"tass_since"`
		UnreviewedCount      int    `json:"unreviewed_count"`
		OldestUnreviewedDays int    `json:"oldest_unreviewed_days"`
		RevertedPresentCount int    `json:"reverted_present_count"`
	}

	type response struct {
		GeneratedAt        string    `json:"generated_at"`
		Repos              []repoRow `json:"repos"`
		PendingInitialScan []string  `json:"pending_initial_scan"`
		BaselineInProgress []string  `json:"baseline_in_progress"`
	}

	rows := make([]repoRow, 0, len(agg.Repos))
	for _, r := range agg.Repos {
		rows = append(rows, repoRow{
			Repo:                 r.FullName,
			TassSince:            r.TassInstalledAt.UTC().Format(time.RFC3339),
			UnreviewedCount:      r.UnreviewedCount,
			OldestUnreviewedDays: r.OldestUnreviewedDays,
			RevertedPresentCount: r.RevertedPresentCount,
		})
	}

	pending := agg.PendingInitialScan
	if pending == nil {
		pending = []string{}
	}
	baselineInProgress := agg.BaselineInProgress
	if baselineInProgress == nil {
		baselineInProgress = []string{}
	}

	resp := response{
		GeneratedAt:        agg.GeneratedAt.UTC().Format(time.RFC3339),
		Repos:              rows,
		PendingInitialScan: pending,
		BaselineInProgress: baselineInProgress,
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp) //nolint:errcheck
}
