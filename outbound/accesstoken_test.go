package outbound

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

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

// A client that got a 401 calls Invalidate before it retries. The retry needs
// a token other than the refused one.
func TestAccessTokenSourceInvalidate(t *testing.T) {
	n := 0
	var src any = AccessTokenSource{Source: &CachedSource{Fetch: func(context.Context) (*oauth2.Token, error) {
		n++
		return &oauth2.Token{AccessToken: fmt.Sprint("at-", n), Expiry: time.Now().Add(time.Hour)}, nil
	}}}
	// The shape of mcpkit's core.InvalidatingTokenSource.
	inv, ok := src.(interface {
		Token() (string, error)
		Invalidate()
	})
	if !ok {
		t.Fatal("AccessTokenSource has no Invalidate")
	}
	for _, want := range []string{"at-1", "at-1"} {
		if got, err := inv.Token(); err != nil || got != want {
			t.Fatalf("Token = %q, %v; want %s", got, err, want)
		}
	}
	inv.Invalidate()
	if got, err := inv.Token(); err != nil || got != "at-2" {
		t.Errorf("after Invalidate, Token = %q, %v; want at-2", got, err)
	}
}

func TestAccessTokenSourceInvalidateWithNothingToDrop(t *testing.T) {
	src := AccessTokenSource{Source: oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "at"})}
	src.Invalidate()
	if got, err := src.Token(); err != nil || got != "at" {
		t.Errorf("Token = %q, %v; want at", got, err)
	}
}
