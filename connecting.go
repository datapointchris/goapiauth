package goapiauth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"
)

// Connecting is a TokenVerifier that has not yet read the identity provider.
// Until Run has built its Verifier it refuses every token as
// ErrProviderUnavailable. A provider that is down when the API starts then
// holds back only the requests that need a token, and the rest of the API
// carries on.
type Connecting struct {
	config                Config
	firstRetry, lastRetry time.Duration

	verifier atomic.Pointer[Verifier]
	failure  atomic.Pointer[error]
}

// identityProviderRead is the msg of every line Run logs. Its outcome field
// is read, unavailable or misconfigured, so one query on the msg finds every
// attempt.
const identityProviderRead = "goapiauth.identity_provider_read"

// NewConnecting is a Connecting for config, which it checks as NewVerifier
// does. Run starts it.
func NewConnecting(config Config) (*Connecting, error) {
	if err := config.check(); err != nil {
		return nil, err
	}
	return &Connecting{config: config, firstRetry: time.Second, lastRetry: time.Minute}, nil
}

// Run builds the Verifier, retrying after each failure with a wait that
// doubles from firstRetry to lastRetry, until it succeeds or ctx ends. A
// discovery document naming another issuer is retried too, because a provider
// still starting can serve one, and every retry is logged.
func (c *Connecting) Run(ctx context.Context, log *slog.Logger) {
	wait := c.firstRetry
	for {
		verifier, err := NewVerifier(ctx, c.config)
		switch {
		case err == nil:
			c.verifier.Store(verifier)
			log.InfoContext(ctx, identityProviderRead, "outcome", "read", "issuer", c.config.Issuer)
			return
		case ctx.Err() != nil:
			return
		}
		c.failure.Store(&err)
		level, outcome := slog.LevelError, "misconfigured"
		if errors.Is(err, ErrProviderUnavailable) {
			level, outcome = slog.LevelWarn, "unavailable"
		}
		log.Log(ctx, level, identityProviderRead, "outcome", outcome, "issuer", c.config.Issuer, "err", err, "retry_in", wait.String())
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = min(2*wait, c.lastRetry)
	}
}

// Ready is nil once Run has built the Verifier, and before then the last
// reason it could not.
func (c *Connecting) Ready() error {
	if c.verifier.Load() != nil {
		return nil
	}
	if failure := c.failure.Load(); failure != nil {
		return *failure
	}
	return errNotReadYet
}

// errNotReadYet is a Connecting's answer before Run has read the provider
// once, whether or not an attempt has failed.
var errNotReadYet = fmt.Errorf("%w: its discovery document and keys are not read yet", ErrProviderUnavailable)

// Verify verifies raw with the Verifier Run built, and refuses it as
// ErrProviderUnavailable before there is one.
func (c *Connecting) Verify(ctx context.Context, raw string) (Identity, error) {
	verifier := c.verifier.Load()
	if verifier == nil {
		return Identity{}, errNotReadYet
	}
	return verifier.Verify(ctx, raw)
}
