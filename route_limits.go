package goapiauth

import (
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"

	"github.com/datapointchris/goapiauth/internal/refusal"
)

// LimitServices passes a request to mux unless its Identity is a service
// client and none of that client's scopes lists the pattern mux routes it to.
// That request is a 403. routes maps each scope to the ServeMux patterns it
// reaches, written as they were registered: "POST /api/v1/reports/{$}".
//
// The pattern comes from mux itself, so a HEAD is judged as the GET route it
// reaches. A service gets a 403 rather than a 404 wherever mux routes it to an
// unlisted pattern, and a missing route is one.
func LimitServices(mux *http.ServeMux, routes map[string][]string, log *slog.Logger) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		identity, ok := IdentityFrom(r.Context())
		if !ok || !identity.Service {
			mux.ServeHTTP(w, r)
			return
		}
		_, pattern := mux.Handler(r)
		var patterns []string
		for _, scope := range identity.Scopes {
			if slices.Contains(routes[scope], pattern) {
				mux.ServeHTTP(w, r)
				return
			}
			patterns = append(patterns, routes[scope]...)
		}
		log.WarnContext(r.Context(), "goapiauth.service_route_refused", "client_id", identity.ClientID, "scopes", identity.Scopes, "pattern", pattern, "path", r.URL.Path)
		refusal.Write(w, http.StatusForbidden, CodeOutsideServiceScope,
			fmt.Sprintf("client %s may not reach %s %s: %s", identity.ClientID, r.Method, r.URL.Path, reachable("its scopes", patterns)))
	})
}

// LimitSessions passes a request on to next unless its Identity came on a
// session and mux routes it to a pattern outside patterns. That request is a
// 403. patterns are ServeMux patterns written as they were registered, as
// LimitServices reads them. A request on a token passes untouched.
//
// LimitServices hands every request it admits straight to mux, sessions
// included, so it goes inside this one:
// LimitSessions(mux, patterns, log)(LimitServices(mux, routes, log)).
func LimitSessions(mux *http.ServeMux, patterns []string, log *slog.Logger) func(http.Handler) http.Handler {
	listed := reachable("sessions", slices.Clone(patterns))
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			identity, ok := IdentityFrom(r.Context())
			if !ok || !identity.Session {
				next.ServeHTTP(w, r)
				return
			}
			_, pattern := mux.Handler(r)
			if slices.Contains(patterns, pattern) {
				next.ServeHTTP(w, r)
				return
			}
			log.WarnContext(r.Context(), "goapiauth.session_route_refused", "subject", identity.Subject, "client_id", identity.ClientID, "pattern", pattern, "path", r.URL.Path)
			refusal.Write(w, http.StatusForbidden, CodeOutsideSessionReach,
				fmt.Sprintf("a session may not reach %s %s: %s", r.Method, r.URL.Path, listed))
		})
	}
}

// reachable says which patterns a caller reaches, so a refused caller reads
// what it may call from the table that refused it.
func reachable(caller string, patterns []string) string {
	if len(patterns) == 0 {
		return caller + " reach no route"
	}
	slices.Sort(patterns)
	return caller + " reach only " + strings.Join(slices.Compact(patterns), ", ")
}
