package server

import (
	"errors"
	"net/http"
	"strings"

	"github.com/tass-security/tass/internal/mitigation"
	"github.com/tass-security/tass/internal/storage"
	"github.com/tass-security/tass/pkg/errs"
)

// FuzzStubHandler serves generated fuzz harnesses for capabilities stored in TASS.
//
// GET /api/v1/fuzz-stub/{capability_id}[?at=<sha>]
//
// Path: everything after /api/v1/fuzz-stub/ is the capability ID.
// Query: ?at=<sha> constrains the search to a specific commit SHA.
//        Omitted → most recent scan containing the ID is used.
// Response: 200 text/plain Go source, 404 when not found, 422 when
//           the capability's category does not require a fuzz stub.
type FuzzStubHandler struct {
	store storage.Store
}

func NewFuzzStubHandler(store storage.Store) *FuzzStubHandler {
	return &FuzzStubHandler{store: store}
}

func (h *FuzzStubHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Strip the route prefix to get the capability ID.
	capID := strings.TrimPrefix(r.URL.Path, "/api/v1/fuzz-stub/")
	if capID == "" {
		http.Error(w, "missing capability ID", http.StatusBadRequest)
		return
	}

	at := r.URL.Query().Get("at")

	cap, err := h.store.GetCapabilityByID(r.Context(), capID, at)
	if err != nil {
		if errors.Is(err, errs.ErrCapabilityNotFound) {
			http.Error(w, "capability not found", http.StatusNotFound)
			return
		}
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	stub, err := mitigation.ValidateFuzzStub(mitigation.GenerateFuzzStub(*cap))
	if err != nil {
		http.Error(w, "fuzz stub generation failed: "+err.Error(), http.StatusInternalServerError)
		return
	}
	if stub == "" {
		http.Error(w, "capability category does not require a fuzz stub", http.StatusUnprocessableEntity)
		return
	}

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte(stub))
}
