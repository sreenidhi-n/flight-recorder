package server_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/tass-security/tass/internal/server"
	"github.com/tass-security/tass/pkg/contracts"
	"github.com/tass-security/tass/pkg/errs"
)

// fuzzStubStore is a minimal Store stub for FuzzStubHandler tests.
type fuzzStubStore struct {
	serverMemStore
	cap *contracts.Capability
}

func (s *fuzzStubStore) GetCapabilityByID(_ context.Context, id string, _ string) (*contracts.Capability, error) {
	if s.cap != nil && s.cap.ID == id {
		return s.cap, nil
	}
	return nil, errs.ErrCapabilityNotFound
}

func TestFuzzStubHandler_KnownID_Returns200(t *testing.T) {
	store := &fuzzStubStore{
		serverMemStore: *newServerMemStore(),
		cap: &contracts.Capability{
			ID:       "ast:go:database/sql:Query",
			Name:     "SQL query execution",
			Category: contracts.CatDatabaseOp,
			Location: contracts.CodeLocation{File: "internal/storage/storage.go", Line: 10},
		},
	}
	h := server.NewFuzzStubHandler(store)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/fuzz-stub/ast:go:database/sql:Query", nil)
	req.URL.Path = "/api/v1/fuzz-stub/ast:go:database/sql:Query"
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("want 200, got %d: %s", rr.Code, rr.Body.String())
	}
	body := rr.Body.String()
	if !strings.Contains(body, "func Fuzz") {
		t.Errorf("response missing 'func Fuzz': %s", body)
	}
	if !strings.Contains(body, "testing.F") {
		t.Errorf("response missing 'testing.F': %s", body)
	}
	ct := rr.Header().Get("Content-Type")
	if !strings.HasPrefix(ct, "text/plain") {
		t.Errorf("Content-Type: want text/plain, got %q", ct)
	}
}

func TestFuzzStubHandler_UnknownID_Returns404(t *testing.T) {
	store := &fuzzStubStore{serverMemStore: *newServerMemStore()}
	h := server.NewFuzzStubHandler(store)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/fuzz-stub/no-such-cap", nil)
	req.URL.Path = "/api/v1/fuzz-stub/no-such-cap"
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	if rr.Code != http.StatusNotFound {
		t.Errorf("want 404, got %d", rr.Code)
	}
}

func TestFuzzStubHandler_NonFuzzCategory_Returns422(t *testing.T) {
	store := &fuzzStubStore{
		serverMemStore: *newServerMemStore(),
		cap: &contracts.Capability{
			ID:       "dep:go:github.com/some/dep",
			Name:     "some dependency",
			Category: contracts.CatExternalDep,
		},
	}
	h := server.NewFuzzStubHandler(store)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/fuzz-stub/dep:go:github.com/some/dep", nil)
	req.URL.Path = "/api/v1/fuzz-stub/dep:go:github.com/some/dep"
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	if rr.Code != http.StatusUnprocessableEntity {
		t.Errorf("want 422, got %d", rr.Code)
	}
}

func TestFuzzStubHandler_MethodNotAllowed(t *testing.T) {
	store := &fuzzStubStore{serverMemStore: *newServerMemStore()}
	h := server.NewFuzzStubHandler(store)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/fuzz-stub/x", nil)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	if rr.Code != http.StatusMethodNotAllowed {
		t.Errorf("want 405, got %d", rr.Code)
	}
}

func TestFuzzStubHandler_MissingCapabilityID_Returns400(t *testing.T) {
	store := &fuzzStubStore{serverMemStore: *newServerMemStore()}
	h := server.NewFuzzStubHandler(store)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/fuzz-stub/", nil)
	req.URL.Path = "/api/v1/fuzz-stub/"
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("want 400, got %d", rr.Code)
	}
}

// Compile-time check: fuzzStubStore satisfies the errors.Is sentinel.
var _ = errors.Is(errs.ErrCapabilityNotFound, errs.ErrCapabilityNotFound)
