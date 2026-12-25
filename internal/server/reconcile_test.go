package server_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/tass-security/tass/internal/auth"
	"github.com/tass-security/tass/internal/server"
)

// TestDispositionHandler_Anonymous_Returns401 verifies D-36 / MM-3:
// anonymous POST to the disposition endpoint must be rejected with 401.
func TestDispositionHandler_Anonymous_Returns401(t *testing.T) {
	store := newServerMemStore()
	sessions := auth.NewSessionStore("test-secret")
	h := server.NewDispositionHandler(store, sessions)

	body, _ := json.Marshal(map[string]any{
		"endpoint_state_id": "ues-1-10.0.0.1-443",
		"repo_id":           1,
		"disposition":       "benign",
		"known_set_sha":     "aaaa",
		"hit_count_at_time": 5,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/reconcile/disposition", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	// No session cookie → anonymous request.

	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Errorf("anonymous disposition: want 401 Unauthorized, got %d: %s", rr.Code, rr.Body.String())
	}
}

// TestDispositionHandler_MethodNotAllowed rejects non-POST methods.
func TestDispositionHandler_MethodNotAllowed(t *testing.T) {
	store := newServerMemStore()
	sessions := auth.NewSessionStore("test-secret")
	h := server.NewDispositionHandler(store, sessions)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/reconcile/disposition", nil)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	if rr.Code != http.StatusMethodNotAllowed {
		t.Errorf("want 405, got %d", rr.Code)
	}
}
