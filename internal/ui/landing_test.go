package ui_test

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/tass-security/tass/internal/auth"
	"github.com/tass-security/tass/internal/storage"
	"github.com/tass-security/tass/internal/ui"
)

// sessionCookie returns a signed session cookie for the given GitHub login.
func sessionCookie(t *testing.T, sessions *auth.SessionStore, login string) *http.Cookie {
	t.Helper()
	w := httptest.NewRecorder()
	if err := sessions.SetSession(w, auth.Session{GitHubLogin: login, CreatedAt: time.Now()}); err != nil {
		t.Fatalf("set session: %v", err)
	}
	cookies := w.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("SetSession produced no cookie")
	}
	return cookies[0]
}

func openLandingDB(t *testing.T) *storage.SQLiteStore {
	t.Helper()
	store, err := storage.Open(":memory:")
	if err != nil {
		t.Fatalf("open in-memory db: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func TestSmartLanding_Solo(t *testing.T) {
	store := openLandingDB(t)
	sessions := auth.NewSessionStore("test-secret-exactly-32-bytes-ok!")
	ctx := t.Context()

	if err := store.UpsertInstallation(ctx, storage.Installation{
		ID: 42, AccountLogin: "solodev", AccountType: "User",
	}); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	if err := store.SetInstallationMeta(ctx, 42, true, time.Now()); err != nil {
		t.Fatalf("set meta: %v", err)
	}

	h := ui.NewIndexHandler(sessions, store)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(sessionCookie(t, sessions, "solodev"))

	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	if rr.Code != http.StatusFound {
		t.Fatalf("want 302, got %d", rr.Code)
	}
	if loc := rr.Header().Get("Location"); loc != "/pending" {
		t.Errorf("want redirect to /pending, got %q", loc)
	}
}

func TestSmartLanding_Team(t *testing.T) {
	store := openLandingDB(t)
	sessions := auth.NewSessionStore("test-secret-exactly-32-bytes-ok!")
	ctx := t.Context()

	if err := store.UpsertInstallation(ctx, storage.Installation{
		ID: 99, AccountLogin: "myorg", AccountType: "Organization",
	}); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	if err := store.SetInstallationMeta(ctx, 99, false, time.Now()); err != nil {
		t.Fatalf("set meta: %v", err)
	}

	h := ui.NewIndexHandler(sessions, store)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(sessionCookie(t, sessions, "myorg"))

	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	if rr.Code != http.StatusFound {
		t.Fatalf("want 302, got %d", rr.Code)
	}
	if loc := rr.Header().Get("Location"); loc != "/dashboard" {
		t.Errorf("want redirect to /dashboard, got %q", loc)
	}
}
