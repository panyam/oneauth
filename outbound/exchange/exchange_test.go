package exchange_test

// See:
//   - RFC 8693 §2.1, §2.2: https://www.rfc-editor.org/rfc/rfc8693#section-2
//   - oneauth issue 619

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/panyam/oneauth/client"
	"github.com/panyam/oneauth/outbound/exchange"
)

const desk = "https://desk.example/mcp"

// fakeAS records each request and answers with answer.
type fakeAS struct {
	*httptest.Server
	forms  []url.Values
	answer map[string]any
}

func newFakeAS(t *testing.T) *fakeAS {
	t.Helper()
	as := &fakeAS{answer: map[string]any{"access_token": "opaque", "token_type": "Bearer", "expires_in": 900}}
	as.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if id, secret, ok := r.BasicAuth(); ok {
			r.PostForm.Set("client_id", id)
			r.PostForm.Set("client_secret", secret)
		}
		as.forms = append(as.forms, r.PostForm)
		if as.answer["error"] != nil {
			w.WriteHeader(http.StatusBadRequest)
		}
		_ = json.NewEncoder(w).Encode(as.answer)
	}))
	t.Cleanup(as.Close)
	return as
}

func (as *fakeAS) source(t *testing.T, adjust func(*exchange.Config)) *exchange.Source {
	t.Helper()
	n := 0
	cfg := exchange.Config{
		Client: client.NewAuthClient(as.URL, nil), ClientID: "agent", ClientSecret: "s3cret",
		Subject:  func(context.Context) (string, error) { n++; return fmt.Sprint("maya-", n), nil },
		Audience: desk, Scopes: []string{"tickets:read", "tickets:write"},
	}
	if adjust != nil {
		adjust(&cfg)
	}
	src, err := exchange.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return src
}

func jwtFor(t *testing.T, aud any) string {
	t.Helper()
	claims := jwt.MapClaims{"sub": "maya"}
	if aud != nil {
		claims["aud"] = aud
	}
	s, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte("k"))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSource_SendsTheExchange(t *testing.T) {
	as := newFakeAS(t)
	src := as.source(t, func(c *exchange.Config) {
		c.Actor = func(context.Context) (string, error) { return "agent-token", nil }
	})
	if tok, err := src.Token(); err != nil || tok.AccessToken != "opaque" {
		t.Fatalf("Token = %v, %v", tok, err)
	}
	want := url.Values{
		"grant_type": {client.TokenExchangeGrantType}, "client_id": {"agent"}, "client_secret": {"s3cret"},
		"subject_token": {"maya-1"}, "subject_token_type": {exchange.AccessTokenType},
		"actor_token": {"agent-token"}, "actor_token_type": {exchange.AccessTokenType},
		"requested_token_type": {exchange.AccessTokenType}, "audience": {desk}, "scope": {"tickets:read tickets:write"},
	}
	if got := as.forms[0].Encode(); got != want.Encode() {
		t.Errorf("form\n got %s\nwant %s", got, want.Encode())
	}
}

func TestSource_ReusesThenExchangesAgainWithTheCurrentSubject(t *testing.T) {
	as := newFakeAS(t)
	now := time.Now()
	src := as.source(t, func(c *exchange.Config) { c.Now = func() time.Time { return now } })
	for _, step := range []struct {
		after time.Duration
		calls int
	}{{0, 1}, {13 * time.Minute, 1}, {2 * time.Minute, 2}} {
		now = now.Add(step.after)
		if _, err := src.Token(); err != nil {
			t.Fatal(err)
		}
		if len(as.forms) != step.calls {
			t.Fatalf("after %v: %d exchanges, want %d", step.after, len(as.forms), step.calls)
		}
	}
	if got := as.forms[1].Get("subject_token"); got != "maya-2" {
		t.Errorf("second exchange sent %q", got)
	}
	src.Invalidate()
	if _, err := src.Token(); err != nil || len(as.forms) != 3 {
		t.Errorf("after Invalidate: %d exchanges, %v", len(as.forms), err)
	}
}

func TestSource_ChecksTheAudienceItGot(t *testing.T) {
	for name, tc := range map[string]struct {
		aud any
		ok  bool
	}{
		"the one asked for":  {desk, true},
		"in a list":          {[]string{"https://as", desk}, true},
		"the AS's default":   {"https://as", false},
		"none":               {nil, false},
		"a longer near miss": {desk + "/x", false},
	} {
		t.Run(name, func(t *testing.T) {
			as := newFakeAS(t)
			as.answer["access_token"] = jwtFor(t, tc.aud)
			tok, err := as.source(t, nil).Token()
			if tc.ok != (err == nil) || (!tc.ok && (!errors.Is(err, exchange.ErrWrongAudience) || tok != nil)) {
				t.Errorf("Token = %v, %v", tok, err)
			}
		})
	}
}

func TestSource_Errors(t *testing.T) {
	boom := errors.New("signed out")
	fails := func(context.Context) (string, error) { return "", boom }
	as := newFakeAS(t)
	for name, adjust := range map[string]func(*exchange.Config){
		"subject": func(c *exchange.Config) { c.Subject = fails },
		"actor":   func(c *exchange.Config) { c.Actor = fails },
	} {
		if _, err := as.source(t, adjust).Token(); !errors.Is(err, boom) {
			t.Errorf("%s: %v", name, err)
		}
	}
	empty := func(c *exchange.Config) { c.Actor = func(context.Context) (string, error) { return "", nil } }
	if _, err := as.source(t, empty).Token(); err == nil {
		t.Error("an empty actor token was accepted")
	}
	if len(as.forms) != 0 {
		t.Errorf("%d requests sent without both tokens", len(as.forms))
	}

	as.answer["token_type"] = "DPoP"
	if _, err := as.source(t, nil).Token(); err == nil {
		t.Error("a DPoP token was accepted")
	}

	as.answer = map[string]any{"error": "invalid_target"}
	src := as.source(t, nil)
	if _, err := src.Token(); err == nil {
		t.Error("a refusal succeeded")
	}
	as.answer = map[string]any{"access_token": "opaque", "token_type": "bearer"}
	if tok, err := src.Token(); err != nil || tok.AccessToken != "opaque" {
		t.Errorf("after a refusal: %v, %v", tok, err)
	}
}

func TestNew_NeedsItsFields(t *testing.T) {
	full := exchange.Config{Client: client.NewAuthClient("https://as", nil), ClientID: "a", Subject: func(context.Context) (string, error) { return "", nil }, Audience: desk}
	if _, err := exchange.New(full); err != nil {
		t.Fatal(err)
	}
	for name, drop := range map[string]func(*exchange.Config){
		"client": func(c *exchange.Config) { c.Client = nil }, "client ID": func(c *exchange.Config) { c.ClientID = "" },
		"subject": func(c *exchange.Config) { c.Subject = nil }, "audience": func(c *exchange.Config) { c.Audience = "" },
	} {
		c := full
		drop(&c)
		if _, err := exchange.New(c); !errors.Is(err, exchange.ErrInvalidConfig) {
			t.Errorf("without %s: %v", name, err)
		}
	}
}
