package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/tass-security/tass/internal/auth"
	"github.com/tass-security/tass/internal/storage"
)

// DispositionHandler serves POST /api/v1/reconcile/disposition.
// Requires an authenticated session (D-36 / MM-3). Anonymous requests receive 401.
// recorded_by is server-resolved from the session — the client cannot supply it.
// The disposition table is append-only; no UPDATE or DELETE path exists.
type DispositionHandler struct {
	store    storage.Store
	sessions *auth.SessionStore
}

// NewDispositionHandler constructs a DispositionHandler.
func NewDispositionHandler(store storage.Store, sessions *auth.SessionStore) *DispositionHandler {
	return &DispositionHandler{store: store, sessions: sessions}
}

type dispositionRequest struct {
	EndpointStateID string `json:"endpoint_state_id"`
	RepoID          int64  `json:"repo_id"`
	Disposition     string `json:"disposition"` // "benign" | "ticketed" | "false_positive"
	TicketRef       string `json:"ticket_ref,omitempty"`
	Note            string `json:"note,omitempty"`
	KnownSetSHA     string `json:"known_set_sha"`
	HitCountAtTime  int    `json:"hit_count_at_time"`
}

func (h *DispositionHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// D-36 / MM-3: hard 401 for anonymous requests. API endpoints do not redirect.
	sess := auth.SessionFromStore(h.sessions, r)
	if sess == nil {
		http.Error(w, "authentication required", http.StatusUnauthorized)
		return
	}

	var req dispositionRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return
	}

	valid := map[string]bool{"benign": true, "ticketed": true, "false_positive": true}
	if !valid[req.Disposition] {
		http.Error(w, fmt.Sprintf("invalid disposition %q; must be benign | ticketed | false_positive", req.Disposition), http.StatusBadRequest)
		return
	}
	if req.EndpointStateID == "" || req.RepoID == 0 {
		http.Error(w, "endpoint_state_id and repo_id are required", http.StatusBadRequest)
		return
	}

	now := time.Now().UTC()
	d := storage.UnanalyzedDisposition{
		ID:              fmt.Sprintf("disp-%s-%d", req.EndpointStateID, now.UnixNano()),
		EndpointStateID: req.EndpointStateID,
		RepoID:          req.RepoID,
		Disposition:     req.Disposition,
		TicketRef:       req.TicketRef,
		Note:            req.Note,
		RecordedBy:      sess.GitHubLogin, // server-resolved (D-36)
		RecordedAt:      now,
		KnownSetSHA:     req.KnownSetSHA,
		HitCountAtTime:  req.HitCountAtTime,
	}

	ctx := r.Context()
	if err := h.store.AppendUnanalyzedDisposition(ctx, d); err != nil {
		http.Error(w, "failed to record disposition", http.StatusInternalServerError)
		return
	}

	// Update the disposed anchor on the endpoint state row.
	if err := h.store.UpdateUnanalyzedEndpointDisposedAnchor(ctx, req.EndpointStateID, req.KnownSetSHA, req.HitCountAtTime); err != nil {
		http.Error(w, "failed to update anchor", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(map[string]string{"id": d.ID, "status": "recorded"}) //nolint:errcheck
}
