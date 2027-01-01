package outbound

import (
	"context"
	"errors"
	"sync"
	"time"

	"golang.org/x/oauth2"
)

// DefaultCachedRefreshBefore is how long before expiry a CachedSource replaces its token.
const DefaultCachedRefreshBefore = time.Minute

// CachedSource is an oauth2.TokenSource that keeps what Fetch returns until shortly before it
// expires. Say a proxy mints a five-minute token for each user and upstream:
//
//	src := &outbound.CachedSource{Fetch: func(context.Context) (*oauth2.Token, error) {
//		expiry := time.Now().Add(5 * time.Minute)
//		tok, err := admin.MintResourceToken(user, appID, key, nil, scopes, nil,
//			admin.WithTTL(5*time.Minute), admin.WithAudience(upstream))
//		return &oauth2.Token{AccessToken: tok, TokenType: "Bearer", Expiry: expiry}, err
//	}}
//
// A source holds one token, so use one per user and upstream. Concurrent callers share one fetch.
// Safe for concurrent use. Don't copy it or change its fields after the first Token call.
type CachedSource struct {
	// Fetch gets a new token. Required. An error is returned to the caller and not cached. A
	// token with no Expiry is returned and not cached, since nothing says when to replace it.
	Fetch func(ctx context.Context) (*oauth2.Token, error)

	// RefreshBefore is how long before expiry to fetch a new token, or half the token's life
	// when that is shorter. Zero means DefaultCachedRefreshBefore.
	RefreshBefore time.Duration

	// Now overrides time.Now, for tests.
	Now func() time.Time

	mu      sync.Mutex
	cached  *oauth2.Token
	expires time.Time
}

// Token is TokenContext with no deadline.
func (s *CachedSource) Token() (*oauth2.Token, error) {
	return s.TokenContext(context.Background())
}

// TokenContext returns the cached token, or fetches one. The returned Expiry is when this source
// will replace the token, so an oauth2.ReuseTokenSource in front keeps the same margin. The real
// expiry is in Extra("expires_at"), and the other extras of Fetch's token are dropped. Callers
// waiting on another caller's fetch wait under that caller's context.
func (s *CachedSource) TokenContext(ctx context.Context) (*oauth2.Token, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cached != nil && s.now().Before(s.cached.Expiry) {
		return s.copyCached(), nil
	}
	if s.Fetch == nil {
		return nil, errors.New("outbound: CachedSource has no Fetch")
	}
	start := s.now()
	tok, err := s.Fetch(ctx)
	if err != nil {
		return nil, err
	}
	if tok == nil || tok.AccessToken == "" {
		return nil, errors.New("outbound: fetch returned no access token")
	}
	if tok.Expiry.IsZero() {
		return tok, nil
	}
	before := s.RefreshBefore
	if before <= 0 {
		before = DefaultCachedRefreshBefore
	}
	before = min(before, max(0, tok.Expiry.Sub(start)/2))
	cp := *tok
	cp.Expiry = tok.Expiry.Add(-before)
	s.cached, s.expires = &cp, tok.Expiry
	return s.copyCached(), nil
}

// Invalidate drops the cached token, so the next call fetches one. Call it when a server answers
// 401 to a token that should still be good.
func (s *CachedSource) Invalidate() {
	s.mu.Lock()
	s.cached = nil
	s.mu.Unlock()
}

func (s *CachedSource) copyCached() *oauth2.Token {
	t := *s.cached
	return t.WithExtra(map[string]any{"expires_at": s.expires})
}

func (s *CachedSource) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

var _ oauth2.TokenSource = (*CachedSource)(nil)
