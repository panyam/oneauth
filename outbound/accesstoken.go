package outbound

import (
	"errors"

	"golang.org/x/oauth2"
)

// AccessTokenSource hands out the access token of an oauth2.TokenSource as a string. client's
// TokenSource and mcpkit's core.TokenSource both declare Token() (string, error), so any source
// in this package, such as an entra.Source, plugs into them through it, as in mcpkit's
//
//	client.WithTokenSource(outbound.AccessTokenSource{Source: src})
//
// Each call goes to Source, so the caching is Source's.
type AccessTokenSource struct {
	Source oauth2.TokenSource
}

// Token returns the access token of Source's current token. A token with an empty access token
// is an error, so a caller never sends "Bearer " with nothing after it.
func (a AccessTokenSource) Token() (string, error) {
	tok, err := a.Source.Token()
	if err != nil {
		return "", err
	}
	if tok == nil || tok.AccessToken == "" {
		return "", errors.New("outbound: token source returned no access token")
	}
	return tok.AccessToken, nil
}

// Invalidate drops Source's cached token if Source can do that, as CachedSource and entra.Source
// can. Otherwise it does nothing. mcpkit's client calls it after a 401, before it asks for a token
// to retry with. Without it a cached source would give back the token the server just refused.
func (a AccessTokenSource) Invalidate() {
	if inv, ok := a.Source.(interface{ Invalidate() }); ok {
		inv.Invalidate()
	}
}
