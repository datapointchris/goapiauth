package tokenorsession_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/datapointchris/gobrowserlogin"

	"github.com/datapointchris/goapiauth"
	"github.com/datapointchris/goapiauth/authtest"
	"github.com/datapointchris/goapiauth/tokenorsession"
)

// sessions answers every request with the same identity or error, and counts
// how often it was asked.
type sessions struct {
	identity gobrowserlogin.Identity
	err      error
	asked    int
}

func (s *sessions) Authenticate(*http.Request) (gobrowserlogin.Identity, error) {
	s.asked++
	return s.identity, s.err
}

// levels records the highest level logged through it, above the level it
// starts at.
type levels struct{ highest slog.Level }

func (l *levels) Enabled(context.Context, slog.Level) bool { return true }
func (l *levels) WithAttrs([]slog.Attr) slog.Handler       { return l }
func (l *levels) WithGroup(string) slog.Handler            { return l }
func (l *levels) Handle(_ context.Context, r slog.Record) error {
	l.highest = max(l.highest, r.Level)
	return nil
}

var whoami = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	identity, _ := goapiauth.IdentityFrom(r.Context())
	_, _ = fmt.Fprintf(w, "%s %s %t", identity.Subject, identity.ClientID, identity.Session)
})

func serve(t *testing.T, handler http.Handler, method, path, authorization string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), method, path, http.NoBody)
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestRequireAdmitsATokenOrASessionAndNeverPairsThem(t *testing.T) {
	provider := authtest.NewProvider(t)
	verifier := provider.Verifier(t, "acme-cli-", "")

	t.Run("a session passes with its subject, groups, scopes and the web client id", func(t *testing.T) {
		s := &sessions{identity: gobrowserlogin.Identity{Subject: "chris", Groups: []string{"admin"}, Scopes: []string{"acme.reports.read"}}}
		scoped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if identity, _ := goapiauth.IdentityFrom(r.Context()); !identity.HasScope("acme.reports.read") {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			whoami(w, r)
		})
		handler := tokenorsession.Require(verifier, s, "acme-web", slog.Default())(goapiauth.RequireGroup("admin", scoped))
		if rec := serve(t, handler, http.MethodGet, "/api", ""); rec.Code != 200 || rec.Body.String() != "chris acme-web true" {
			t.Errorf("answered %d %q, want chris on acme-web's session through the admin group and its scope", rec.Code, rec.Body)
		}
	})

	t.Run("a token passes as its own client without asking the session", func(t *testing.T) {
		s := &sessions{err: gobrowserlogin.ErrNoSession}
		rec := serve(t, tokenorsession.Require(verifier, s, "acme-web", slog.Default())(whoami), http.MethodGet, "/api", "Bearer "+provider.Person(t, "acme-cli-desk", "chris"))
		if rec.Code != 200 || rec.Body.String() != "chris acme-cli-desk false" || s.asked != 0 {
			t.Errorf("answered %d %q and asked the session %d times, want chris on acme-cli-desk's token and none", rec.Code, rec.Body, s.asked)
		}
	})

	t.Run("a rejected token never falls through to a session", func(t *testing.T) {
		s := &sessions{identity: gobrowserlogin.Identity{Subject: "chris"}}
		rec := serve(t, tokenorsession.Require(verifier, s, "acme-web", slog.Default())(whoami), http.MethodGet, "/api", "Bearer not.a.token")
		if rec.Code != 401 || s.asked != 0 {
			t.Errorf("answered %d and asked the session %d times, want 401 and none", rec.Code, s.asked)
		}
	})

	// A login still connecting answers as gobrowserlogin.Connecting does, with
	// ErrNotReady wrapping why its last attempt failed.
	notReady := fmt.Errorf("%w: %w", gobrowserlogin.ErrNotReady, errors.New("reach the provider: connection refused"))
	for name, tc := range map[string]struct {
		err    error
		status int
		code   string
		level  slog.Level
	}{
		"no session":           {gobrowserlogin.ErrNoSession, 401, goapiauth.CodeMissingToken, slog.LevelDebug},
		"no CSRF header":       {gobrowserlogin.ErrNoCSRFHeader, 403, goapiauth.CodeMissingCSRFHeader, slog.LevelDebug},
		"a login not ready":    {notReady, 503, goapiauth.CodeIdentityProviderUnavailable, slog.LevelWarn},
		"a session store down": {errors.New("connection refused"), 503, goapiauth.CodeSessionStoreUnavailable, slog.LevelError},
	} {
		t.Run(name, func(t *testing.T) {
			logged := &levels{highest: slog.LevelDebug}
			rec := serve(t, tokenorsession.Require(verifier, &sessions{err: tc.err}, "acme-web", slog.New(logged))(whoami), http.MethodGet, "/api", "")
			var refusal goapiauth.Refusal
			if err := json.NewDecoder(rec.Body).Decode(&refusal); err != nil {
				t.Fatalf("a %d body is not a refusal: %v", rec.Code, err)
			}
			if rec.Code != tc.status || refusal.Code != tc.code || logged.highest != tc.level {
				t.Errorf("answered %d %q and logged up to %v, want %d %q and %v", rec.Code, refusal.Code, logged.highest, tc.status, tc.code, tc.level)
			}
		})
	}

	t.Run("the login is reached before a session exists", func(t *testing.T) {
		s := &sessions{err: gobrowserlogin.ErrNoSession}
		rec := serve(t, tokenorsession.Require(verifier, s, "acme-web", slog.Default(), "/api/auth/login")(whoami), http.MethodGet, "/api/auth/login", "")
		if rec.Code != 200 || s.asked != 0 {
			t.Errorf("answered %d and asked the session %d times, want 200 and none", rec.Code, s.asked)
		}
	})
}

func TestLimitSessionsKeepsASessionToItsRoutesAndHandsEveryTokenOn(t *testing.T) {
	provider := authtest.NewProvider(t)
	mux := http.NewServeMux()
	mux.Handle("GET /reports", whoami)
	mux.Handle("POST /reports", whoami)
	limited := goapiauth.LimitSessions(mux, []string{"GET /reports"}, slog.Default())(
		goapiauth.LimitServices(mux, map[string][]string{"acme.read": {"GET /reports"}}, slog.Default()))
	s := &sessions{identity: gobrowserlogin.Identity{Subject: "chris"}}
	handler := tokenorsession.Require(provider.Verifier(t, "acme-cli-", "acme-svc-"), s, "acme-web", slog.Default())(limited)
	person := "Bearer " + provider.Person(t, "acme-cli-desk", "chris")
	reader := "Bearer " + provider.Sign(t, "at+jwt", map[string]any{"client_id": "acme-svc-reader", "scp": []string{"acme.read"}})

	// A 200 carries whoami's identity, and a 403 carries a refusal's code and
	// the pattern its message names as reachable.
	for _, tc := range []struct {
		name, method, authorization string
		status                      int
		identity, code, reachable   string
	}{
		{"a session inside its routes", http.MethodGet, "", 200, "chris acme-web true", "", ""},
		{"a session outside its routes", http.MethodPost, "", 403, "", goapiauth.CodeOutsideSessionReach, "GET /reports"},
		{"a person's token outside the session routes", http.MethodPost, person, 200, "chris acme-cli-desk false", "", ""},
		{"a service token reaches its scope check", http.MethodPost, reader, 403, "", goapiauth.CodeOutsideServiceScope, "GET /reports"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := serve(t, handler, tc.method, "/reports", tc.authorization)
			if rec.Code != tc.status {
				t.Fatalf("answered %d %s, want %d", rec.Code, rec.Body, tc.status)
			}
			if tc.status == 200 {
				if got := rec.Body.String(); got != tc.identity {
					t.Errorf("answered %q, want %q", got, tc.identity)
				}
				return
			}
			var refusal goapiauth.Refusal
			if err := json.NewDecoder(rec.Body).Decode(&refusal); err != nil {
				t.Fatalf("a %d body is not a refusal: %v", rec.Code, err)
			}
			if refusal.Code != tc.code || !strings.Contains(refusal.Message, tc.reachable) {
				t.Errorf("refused with %+v, want code %q naming %s", refusal, tc.code, tc.reachable)
			}
		})
	}
}
