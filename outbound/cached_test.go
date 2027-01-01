package outbound_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/panyam/oneauth/admin"
	"github.com/panyam/oneauth/outbound"
	"golang.org/x/oauth2"
)

// counted fetches tokens named t1, t2, ... that live for life.
func counted(life time.Duration) (*outbound.CachedSource, *int, *time.Time) {
	now, n := time.Unix(1_800_000_000, 0), 0
	src := &outbound.CachedSource{Now: func() time.Time { return now }}
	src.Fetch = func(context.Context) (*oauth2.Token, error) {
		n++
		tok := &oauth2.Token{AccessToken: fmt.Sprint("t", n), TokenType: "Bearer"}
		if life != 0 {
			tok.Expiry = now.Add(life)
		}
		return tok, nil
	}
	return src, &n, &now
}

func wantToken(t *testing.T, src *outbound.CachedSource, want string) *oauth2.Token {
	t.Helper()
	tok, err := src.Token()
	if err != nil || tok.AccessToken != want {
		t.Fatalf("Token = %v, %v; want %s", tok, err, want)
	}
	return tok
}

func TestCachedSource_RenewsBeforeExpiry(t *testing.T) {
	src, _, now := counted(15 * time.Minute)
	start := *now
	tok := wantToken(t, src, "t1")
	if !tok.Expiry.Equal(start.Add(14*time.Minute)) || !tok.Extra("expires_at").(time.Time).Equal(start.Add(15*time.Minute)) {
		t.Errorf("Expiry = %v, expires_at = %v", tok.Expiry, tok.Extra("expires_at"))
	}
	*now = start.Add(14*time.Minute - time.Second)
	wantToken(t, src, "t1")
	*now = start.Add(14 * time.Minute)
	wantToken(t, src, "t2")
}

func TestCachedSource_ShortTokenIsReusedForHalfItsLife(t *testing.T) {
	src, _, now := counted(40 * time.Second)
	wantToken(t, src, "t1")
	*now = now.Add(19 * time.Second)
	wantToken(t, src, "t1")
	*now = now.Add(time.Second)
	wantToken(t, src, "t2")
}

func TestCachedSource_NotCached(t *testing.T) {
	src, _, _ := counted(0)
	wantToken(t, src, "t1")
	wantToken(t, src, "t2")
	expired, _, _ := counted(-time.Minute)
	wantToken(t, expired, "t1")
	wantToken(t, expired, "t2")
}

func TestCachedSource_Invalidate(t *testing.T) {
	src, _, _ := counted(time.Hour)
	wantToken(t, src, "t1")
	src.Invalidate()
	wantToken(t, src, "t2")
}

func TestCachedSource_ErrorsAreNotCached(t *testing.T) {
	boom := errors.New("boom")
	var answer *oauth2.Token
	err := boom
	src := &outbound.CachedSource{Fetch: func(context.Context) (*oauth2.Token, error) { return answer, err }}
	if _, got := src.Token(); !errors.Is(got, boom) {
		t.Errorf("err = %v", got)
	}
	err = nil
	for _, answer = range []*oauth2.Token{nil, {}} {
		if _, got := src.Token(); got == nil {
			t.Errorf("fetch returning %v succeeded", answer)
		}
	}
	answer = &oauth2.Token{AccessToken: "ok", Expiry: time.Now().Add(time.Hour)}
	wantToken(t, src, "ok")
	if _, got := new(outbound.CachedSource).Token(); got == nil {
		t.Error("no Fetch succeeded")
	}
}

func TestCachedSource_ConcurrentCallersShareOneFetch(t *testing.T) {
	src, n, _ := counted(time.Hour)
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() { _, _ = src.Token() })
	}
	wg.Wait()
	if *n != 1 {
		t.Errorf("%d fetches", *n)
	}
}

func ExampleCachedSource_mint() {
	key, fetches := []byte("app-signing-secret-of-32-bytes-ok"), 0
	src := &outbound.CachedSource{Fetch: func(context.Context) (*oauth2.Token, error) {
		fetches++
		expiry := time.Now().Add(5 * time.Minute)
		tok, err := admin.MintResourceToken("maya", "proxy", key, nil, []string{"tickets:read"}, nil,
			admin.WithTTL(5*time.Minute), admin.WithAudience("https://desk.example/mcp"))
		return &oauth2.Token{AccessToken: tok, TokenType: "Bearer", Expiry: expiry}, err
	}}
	a, _ := src.Token()
	b, _ := src.Token()
	fmt.Println(a.AccessToken == b.AccessToken, fetches)
	// Output: true 1
}
