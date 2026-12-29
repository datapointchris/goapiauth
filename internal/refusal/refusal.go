// Package refusal writes the body every request goapiauth turns away answers
// with.
package refusal

import (
	"encoding/json"
	"log/slog"
	"net/http"
)

// Refusal is the JSON body of every request goapiauth turns away.
type Refusal struct {
	// Error is the HTTP status text, such as "Unauthorized".
	Error string `json:"error"`
	// Message says what is wrong with the request, never which check a token
	// failed.
	Message string `json:"message"`
	// Code is one of goapiauth's Code constants, for a client to branch on.
	Code string `json:"code"`
}

// Write answers status with a Refusal carrying its status text, message and
// code.
func Write(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(Refusal{Error: http.StatusText(status), Message: message, Code: code})
}

// Unauthorized answers 401 with the RFC 6750 Bearer challenge, naming
// bearerError in it where that is not empty, and the body Write gives it.
func Unauthorized(w http.ResponseWriter, bearerError, code, message string) {
	challenge := "Bearer"
	if bearerError != "" {
		challenge += ` error="` + bearerError + `"`
	}
	w.Header().Set("WWW-Authenticate", challenge)
	Write(w, http.StatusUnauthorized, code, message)
}

// Ended answers a request whose context ended before its credential was
// checked: an Info line under the caller's event, with outcome request_ended,
// err and the path, and a 503 carrying code. The message says the request
// ended before its what. The caller left or its deadline passed, so nothing
// failed that an operator must look at. A caller still waiting is told to try
// again.
func Ended(w http.ResponseWriter, log *slog.Logger, r *http.Request, err error, event, code, what string) {
	log.InfoContext(r.Context(), event, "outcome", "request_ended", "err", err, "path", r.URL.Path)
	Write(w, http.StatusServiceUnavailable, code, "the request ended before its "+what)
}
