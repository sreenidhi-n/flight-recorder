package github

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestDetectSoloInstallation_Single(t *testing.T) {
	// Mock GitHub collaborators API returning exactly one collaborator.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/repos/alice/myrepo/collaborators" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{"login": "alice"},
		})
	}))
	defer srv.Close()

	solo, err := detectSoloInstallation(t.Context(), srv.Client(), srv.URL, "alice", "myrepo")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !solo {
		t.Error("expected solo=true for single collaborator, got false")
	}
}

func TestDetectSoloInstallation_Team(t *testing.T) {
	// Mock GitHub collaborators API returning two collaborators.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/repos/myorg/myrepo/collaborators" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{"login": "alice"},
			{"login": "bob"},
		})
	}))
	defer srv.Close()

	solo, err := detectSoloInstallation(t.Context(), srv.Client(), srv.URL, "myorg", "myrepo")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if solo {
		t.Error("expected solo=false for two collaborators, got true")
	}
}
