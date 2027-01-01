// Package exchange gets a token for each server an agent calls, from the token it got when the
// user signed in (RFC 8693 token exchange).
//
// Say an agent signed Maya in and calls a help desk and a billing server. It builds one Source per
// server:
//
//	desk, err := exchange.New(exchange.Config{
//		Client:       client.NewAuthClient("https://login.example", nil),
//		ClientID:     "support-agent",
//		ClientSecret: secret,
//		Subject:      mayasAccessToken, // func(context.Context) (string, error)
//		Audience:     "https://desk.example/mcp",
//		Scopes:       []string{"tickets:read"},
//	})
//
// desk's tokens work only at the help desk. The Source keeps each one until shortly before it
// expires, then exchanges again.
package exchange

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/panyam/oneauth/client"
	"github.com/panyam/oneauth/outbound"
	"golang.org/x/oauth2"
)

// AccessTokenType is the RFC 8693 §3 token type of an OAuth access token.
const AccessTokenType = "urn:ietf:params:oauth:token-type:access_token"

var (
	// ErrInvalidConfig is wrapped by New for a Config with a required field missing.
	ErrInvalidConfig = errors.New("exchange: invalid config")

	// ErrWrongAudience means the server issued a token that doesn't name the audience asked
	// for. Some servers ignore the parameter. The token would be refused, or would work at
	// servers it was never meant for, so the Source doesn't hand it out.
	ErrWrongAudience = errors.New("exchange: the issued token is not for the requested audience")
)

// Config says whose token to exchange, as which client, and for which server.
type Config struct {
	// Client talks to the authorization server. Required. Sources can share one.
	Client *client.AuthClient

	// ClientID and ClientSecret are the agent's own credentials. ClientAssertion replaces the
	// secret with a signed assertion (private_key_jwt). ClientID is required.
	ClientID        string
	ClientSecret    string
	ClientAssertion *client.ClientAssertionConfig

	// Subject returns the user's current token. It runs before each exchange, so it can refresh
	// the token first. Required. It must always return the same user's token: the Source
	// caches what it got, and would hand one user's token to another.
	Subject func(ctx context.Context) (string, error)

	// SubjectType is the type of Subject's token. Empty means AccessTokenType.
	SubjectType string

	// Actor returns the agent's own token, when the issued token should say that the agent is
	// acting for the user. Nil sends no actor.
	Actor func(ctx context.Context) (string, error)

	// ActorType is the type of Actor's token. Empty means AccessTokenType.
	ActorType string

	// Audience is the server the tokens are for. Required.
	Audience string

	// Scopes to ask for. Empty leaves the choice to the authorization server.
	Scopes []string

	// RefreshBefore is how long before expiry to exchange again. Zero means
	// outbound.DefaultCachedRefreshBefore.
	RefreshBefore time.Duration

	// Now overrides time.Now, for tests.
	Now func() time.Time
}

// Source is an oauth2.TokenSource of tokens for one user at one server. It caches them as
// outbound.CachedSource does, and has its Token, TokenContext and Invalidate. Safe for concurrent
// use.
type Source struct {
	*outbound.CachedSource
	cfg Config
}

// New checks cfg and builds a Source. It contacts no server, so wrong credentials show on the
// first Token call.
func New(cfg Config) (*Source, error) {
	switch {
	case cfg.Client == nil:
		return nil, fmt.Errorf("%w: client is required", ErrInvalidConfig)
	case cfg.ClientID == "":
		return nil, fmt.Errorf("%w: client ID is required", ErrInvalidConfig)
	case cfg.Subject == nil:
		return nil, fmt.Errorf("%w: subject is required", ErrInvalidConfig)
	case cfg.Audience == "":
		return nil, fmt.Errorf("%w: audience is required", ErrInvalidConfig)
	}
	if cfg.SubjectType == "" {
		cfg.SubjectType = AccessTokenType
	}
	if cfg.ActorType == "" {
		cfg.ActorType = AccessTokenType
	}
	s := &Source{cfg: cfg}
	s.CachedSource = &outbound.CachedSource{Fetch: s.fetch, RefreshBefore: cfg.RefreshBefore, Now: cfg.Now}
	return s, nil
}

func (s *Source) fetch(ctx context.Context) (*oauth2.Token, error) {
	c := s.cfg
	subject, err := c.Subject(ctx)
	if err != nil {
		return nil, fmt.Errorf("exchange: subject token: %w", err)
	}
	req := &client.TokenExchangeRequest{
		ClientID: c.ClientID, ClientSecret: c.ClientSecret, ClientAssertion: c.ClientAssertion,
		SubjectToken: subject, SubjectTokenType: c.SubjectType,
		RequestedTokenType: AccessTokenType,
		Audience:           []string{c.Audience}, Scope: c.Scopes,
	}
	if c.Actor != nil {
		if req.ActorToken, err = c.Actor(ctx); err != nil {
			return nil, fmt.Errorf("exchange: actor token: %w", err)
		}
		if req.ActorToken == "" {
			// Sending none would get a token that hides the agent.
			return nil, errors.New("exchange: actor token is empty")
		}
		req.ActorTokenType = c.ActorType
	}
	now := time.Now
	if c.Now != nil {
		now = c.Now
	}
	start := now()
	resp, err := c.Client.TokenExchange(ctx, req)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(resp.TokenType, "Bearer") {
		return nil, fmt.Errorf("exchange: the server issued a %q token, not a bearer token", resp.TokenType)
	}
	if err := checkAudience(resp.AccessToken, c.Audience); err != nil {
		return nil, err
	}
	tok := &oauth2.Token{AccessToken: resp.AccessToken, TokenType: "Bearer"}
	if resp.ExpiresIn > 0 {
		tok.Expiry = start.Add(time.Duration(resp.ExpiresIn) * time.Second)
	}
	return tok, nil
}

// checkAudience reads the aud of a JWT without checking its signature, since the token came
// straight from the authorization server and the target server will check it. An opaque token
// can't be read, so it passes.
func checkAudience(token, want string) error {
	var claims jwt.RegisteredClaims
	if _, _, err := jwt.NewParser().ParseUnverified(token, &claims); err != nil {
		return nil
	}
	for _, aud := range claims.Audience {
		if aud == want {
			return nil
		}
	}
	return fmt.Errorf("%w: asked for %q, got %q", ErrWrongAudience, want, []string(claims.Audience))
}

var _ oauth2.TokenSource = (*Source)(nil)
