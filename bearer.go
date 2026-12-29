package goapiauth

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"

	"github.com/datapointchris/goapiauth/internal/publicpath"
	"github.com/datapointchris/goapiauth/internal/refusal"
)

// TokenVerifier is what RequireBearer checks a token with, as *Verifier and
// *Connecting do.
type TokenVerifier interface {
	Verify(ctx context.Context, raw string) (Identity, error)
}

type contextKey struct{}

// bearerTokenRefused is the msg of every line RequireBearer logs. Its outcome
// field says which refusal it was, so one query on the msg finds them all.
const bearerTokenRefused = "goapiauth.bearer_token_refused"

// RequireBearer passes a request to next only when it carries a bearer token
// verifier accepts, and puts the token's Identity on its context. A request
// for one of the public paths, or for ProtectedResourcePath, passes with
// none: a CLI reads the metadata before it holds a token.
//
// A missing or rejected token is a 401 carrying the RFC 6750 Bearer
// challenge, and a provider that cannot be read is a 503. Each is logged with
// its reason, which the body does not carry. A request whose context ended
// before its token was verified is a 503 too: a deadline the API set ends it
// as surely as a caller leaving, and that caller is still waiting.
func RequireBearer(verifier TokenVerifier, log *slog.Logger, public ...string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if publicpath.Admits(r.URL.Path, public) {
				next.ServeHTTP(w, r)
				return
			}
			ctx := r.Context()
			raw := BearerToken(r.Header.Get("Authorization"))
			if raw == "" {
				refusal.Unauthorized(w, "", CodeMissingToken, "the request carries no bearer token")
				return
			}
			identity, err := verifier.Verify(ctx, raw)
			switch {
			case err == nil:
				next.ServeHTTP(w, r.WithContext(WithIdentity(ctx, identity)))
			case ctx.Err() != nil:
				refusal.Ended(w, log, r, err, bearerTokenRefused, CodeIdentityProviderUnavailable, "token was verified")
			case errors.Is(err, ErrProviderUnavailable):
				log.ErrorContext(ctx, bearerTokenRefused, "outcome", "provider_unavailable", "err", err, "path", r.URL.Path)
				refusal.Write(w, http.StatusServiceUnavailable, CodeIdentityProviderUnavailable,
					"the identity provider is unavailable, so no token can be verified")
			default:
				log.WarnContext(ctx, bearerTokenRefused, "outcome", "invalid_token", "err", err, "path", r.URL.Path)
				refusal.Unauthorized(w, "invalid_token", CodeInvalidToken, "the bearer token is not valid")
			}
		})
	}
}

// WithIdentity is ctx carrying identity, as RequireBearer leaves it. A
// session middleware, or a development server running none, sets it the same
// way.
func WithIdentity(ctx context.Context, identity Identity) context.Context {
	return context.WithValue(ctx, contextKey{}, identity)
}

// IdentityFrom is the identity established for the request.
func IdentityFrom(ctx context.Context) (Identity, bool) {
	identity, ok := ctx.Value(contextKey{}).(Identity)
	return identity, ok
}

// BearerToken is the credential in an Authorization header, or "" when the
// header is absent or names another scheme.
func BearerToken(header string) string {
	const prefix = "Bearer "
	if len(header) < len(prefix) || !strings.EqualFold(header[:len(prefix)], prefix) {
		return ""
	}
	return strings.TrimSpace(header[len(prefix):])
}

// RequireGroup passes a request to next only when its Identity is in group,
// and refuses every other with a 403.
func RequireGroup(group string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		identity, _ := IdentityFrom(r.Context())
		if !slices.Contains(identity.Groups, group) {
			refusal.Write(w, http.StatusForbidden, CodeOutsideGroup, "this needs membership in the "+group+" group")
			return
		}
		next.ServeHTTP(w, r)
	})
}
