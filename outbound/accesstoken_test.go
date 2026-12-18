package outbound

import (
	"errors"
	"testing"

	"golang.org/x/oauth2"
)

func TestAccessTokenSourceReturnsTheAccessToken(t *testing.T) {
	got, err := AccessTokenSource{Source: oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "at"})}.Token()
	if err != nil || got != "at" {
		t.Errorf("Token = %q, %v; want at", got, err)
	}
	if _, err := (AccessTokenSource{Source: oauth2.StaticTokenSource(&oauth2.Token{})}).Token(); err == nil {
		t.Error("Token with an empty access token succeeded")
	}
	boom := errors.New("boom")
	if _, err := (AccessTokenSource{Source: failing{boom}}).Token(); !errors.Is(err, boom) {
		t.Errorf("Token = %v, want the source's error", err)
	}
}

type failing struct{ err error }

func (f failing) Token() (*oauth2.Token, error) { return nil, f.err }
