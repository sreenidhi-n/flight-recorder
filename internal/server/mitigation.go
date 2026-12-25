package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/tass-security/tass/internal/mitigation"
	"github.com/tass-security/tass/internal/storage"
	"github.com/tass-security/tass/pkg/errs"
)

// MitigationHandler serves on-demand mitigation guidance for a capability.
//
// GET /api/v1/mitigation/{capability_id}?repo_id=<N>
//
// Path: everything after /api/v1/mitigation/ is the capability ID.
// Query: repo_id (required) — the repository the cap belongs to.
// Response: 200 JSON (MitigationData) by default;
//           200 text/markdown when Accept: text/markdown is sent.
//           404 when the capability has no metadata row for the repo.
//           400 when repo_id is missing or invalid.
type MitigationHandler struct {
	store storage.Store
}

func NewMitigationHandler(store storage.Store) *MitigationHandler {
	return &MitigationHandler{store: store}
}

func (h *MitigationHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	capID := strings.TrimPrefix(r.URL.Path, "/api/v1/mitigation/")
	if capID == "" {
		http.Error(w, "missing capability ID", http.StatusBadRequest)
		return
	}

	repoIDStr := r.URL.Query().Get("repo_id")
	if repoIDStr == "" {
		http.Error(w, "repo_id query parameter is required", http.StatusBadRequest)
		return
	}
	repoID, err := strconv.ParseInt(repoIDStr, 10, 64)
	if err != nil || repoID <= 0 {
		http.Error(w, "repo_id must be a positive integer", http.StatusBadRequest)
		return
	}

	data, err := mitigation.ForCap(r.Context(), h.store, repoID, capID)
	if err != nil {
		if errors.Is(err, errs.ErrCapabilityNotFound) {
			http.Error(w, "capability not found", http.StatusNotFound)
			return
		}
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	// Serve Markdown when the client explicitly requests it.
	if strings.Contains(r.Header.Get("Accept"), "text/markdown") {
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		_, _ = w.Write([]byte(mitigation.MarkdownFromData(data)))
		return
	}

	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(data)
}
