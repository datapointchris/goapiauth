// Package tokenorsession admits a request to a Go web API that carries either
// a bearer token goapiauth verifies or a gobrowserlogin session.
//
// A command-line client sends the provider's access token. The API's own
// single-page front end sends the session cookie gobrowserlogin set, with its
// CSRF header. A request carrying a bearer credential is judged on it alone
// and never reaches the session, so a caller cannot pair a junk token with a
// stolen cookie.
package tokenorsession

import (
	"errors"
	"log/slog"
	"net/http"

	"github.com/datapointchris/gobrowserlogin"

	"github.com/datapointchris/goapiauth"
	"github.com/datapointchris/goapiauth/internal/publicpath"
	"github.com/datapointchris/goapiauth/internal/refusal"
)

// sessionRefused is the msg of every line Require logs for a session it turns
// away. Its outcome field says which refusal it was, so one query on the msg
// finds them all.
const sessionRefused = "goapiauth.session_refused"

// Sessions is what Require authenticates a browser with, as
// *gobrowserlogin.Sessions does.
type Sessions interface {
	Authenticate(r *http.Request) (gobrowserlogin.Identity, error)
}

// Require passes a request to next when it carries a bearer token verifier
// accepts, or a session sessions authenticates, and puts the caller's
// goapiauth.Identity on its context. A session's Identity carries its Subject,
// Groups and the Scopes its login was granted, webClientID as its ClientID, and
// Session set. webClientID names
// the browser login's own client at the provider. A request for one of the
// public paths, or for
// goapiauth.ProtectedResourcePath, passes with neither: the browser login's
// routes are reached before a session exists.
//
// A bearer request is answered as goapiauth.RequireBearer answers it, and
// every refusal carries one of goapiauth's codes. A request with no credential
// at all is a 401, and a session cookie without the CSRF header is a 403. A
// login that has not reached the identity provider yet, as
// gobrowserlogin.ErrNotReady says, is a 503 with
// goapiauth.CodeIdentityProviderUnavailable. A session store that cannot be
// read is a 503 with goapiauth.CodeSessionStoreUnavailable.
func Require(verifier goapiauth.TokenVerifier, sessions Sessions, webClientID string, log *slog.Logger, public ...string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		bearer := goapiauth.RequireBearer(verifier, log)(next)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if publicpath.Admits(r.URL.Path, public) {
				next.ServeHTTP(w, r)
				return
			}
			if goapiauth.BearerToken(r.Header.Get("Authorization")) != "" {
				bearer.ServeHTTP(w, r)
				return
			}
			identity, err := sessions.Authenticate(r)
			switch {
			case errors.Is(err, gobrowserlogin.ErrNoSession):
				refusal.Unauthorized(w, "", goapiauth.CodeMissingToken, "the request carries no credential this API accepts")
			case errors.Is(err, gobrowserlogin.ErrNoCSRFHeader):
				refusal.Write(w, http.StatusForbidden, goapiauth.CodeMissingCSRFHeader,
					"a request carrying the session cookie must send the "+gobrowserlogin.CSRFHeader+" header")
			case r.Context().Err() != nil:
				refusal.Ended(w, log, r, err, sessionRefused, goapiauth.CodeSessionStoreUnavailable, "session was read")
			case errors.Is(err, gobrowserlogin.ErrNotReady):
				// The login is still connecting, so no store was read. err wraps
				// the reason its last attempt failed.
				log.WarnContext(r.Context(), sessionRefused, "outcome", "login_not_ready", "err", err, "path", r.URL.Path)
				refusal.Write(w, http.StatusServiceUnavailable, goapiauth.CodeIdentityProviderUnavailable,
					"the identity provider is unavailable, so no session can be checked")
			case err != nil:
				log.ErrorContext(r.Context(), sessionRefused, "outcome", "store_unavailable", "err", err, "path", r.URL.Path)
				refusal.Write(w, http.StatusServiceUnavailable, goapiauth.CodeSessionStoreUnavailable, "the session store is unavailable")
			default:
				caller := goapiauth.Identity{
					Subject: identity.Subject, Username: identity.Username, Groups: identity.Groups,
					Scopes: identity.Scopes, ClientID: webClientID, Session: true,
				}
				next.ServeHTTP(w, r.WithContext(goapiauth.WithIdentity(r.Context(), caller)))
			}
		})
	}
}
