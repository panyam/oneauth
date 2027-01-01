package main

// An agent signs a user in, then exchanges the user's token for one per
// server it calls (issues 333 and 619).
//
// See: https://www.rfc-editor.org/rfc/rfc8693

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/panyam/oneauth/apiauth"
	"github.com/panyam/oneauth/client"
	"github.com/panyam/oneauth/keys"
	"github.com/panyam/oneauth/outbound/exchange"
)

const (
	deskURL    = "https://desk.example/mcp"
	billingURL = "https://billing.example/mcp"
	scopeRead  = "tickets:read"
)

type agentFixture struct {
	*loginFixture
	secret string
}

// newAgentFixture is a server with own-token exchange on, and a confidential
// client registered for the code flow.
func newAgentFixture(t *testing.T, tokenExchangeYAML string) *agentFixture {
	t.Helper()
	f := newLoginFixtureConfig(t,
		fmt.Sprintf("  signing_alg: ES256\n  ephemeral_signing_key: true\n  resources: [%q, %q]", deskURL, billingURL),
		tokenExchangeYAML)
	reg, _ := json.Marshal(map[string]any{
		"client_name": "support agent", "redirect_uris": []string{f.redirect}, "response_types": []string{"code"},
		"grant_types": []string{"authorization_code", "client_credentials", client.TokenExchangeGrantType},
		"scope":       scopeRead, "token_endpoint_auth_method": "client_secret_post",
	})
	resp, err := f.http.Post(f.url+"/apps/dcr", "application/json", strings.NewReader(string(reg)))
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	var app struct {
		ClientID string `json:"client_id"`
		Secret   string `json:"client_secret"`
	}
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&app))
	return &agentFixture{f.forClient(app.ClientID), app.Secret}
}

// signIn runs the browser login and returns the user's access token.
func (f *agentFixture) signIn(t *testing.T) string {
	t.Helper()
	code := approveCodeAs(t, f.loginFixture, loginTestEmail, loginTestPassword, f.authorizePath()+"&scope="+url.QueryEscape(scopeRead))
	status, tok := postToken(t, f.url, url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {f.redirect},
		"client_id": {f.clientID}, "client_secret": {f.secret}, "code_verifier": {strings.Repeat("v", 43)},
	})
	require.Equal(t, http.StatusOK, status, tok)
	return tok["access_token"].(string)
}

// resourceServer is an MCP server's side: it knows the AS only by its JWKS,
// and takes tokens for its own URL.
func resourceServer(t *testing.T, as, self string) *httptest.Server {
	t.Helper()
	ks := keys.NewJWKSKeyStore(as + "/.well-known/jwks.json")
	require.NoError(t, ks.Start())
	t.Cleanup(ks.Stop)
	v := apiauth.NewJWTValidator(apiauth.JWTValidatorConfig{KeyLookup: ks, Issuer: as, Audience: self})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		resp, err := v.ValidateToken(r.Context(), &apiauth.ValidateTokenRequest{Token: strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")})
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"user": resp.Info.Subject, "scopes": resp.Info.Scopes, "act": resp.Info.Actor})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func call(t *testing.T, srv *httptest.Server, token string) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	body := map[string]any{}
	_ = json.NewDecoder(resp.Body).Decode(&body)
	return resp.StatusCode, body
}

func (f *agentFixture) source(t *testing.T, login, audience string, actor func(context.Context) (string, error)) *exchange.Source {
	t.Helper()
	src, err := exchange.New(exchange.Config{
		Client: client.NewAuthClient(f.url, nil, client.WithTokenEndpoint("/api/token")), ClientID: f.clientID, ClientSecret: f.secret,
		Subject:  func(context.Context) (string, error) { return login, nil },
		Audience: audience, Scopes: []string{scopeRead}, Actor: actor,
	})
	require.NoError(t, err)
	return src
}

func TestTokenExchange_OneTokenPerServer(t *testing.T) {
	f := newAgentFixture(t, "token_exchange:\n  own_tokens: true")
	assert.Contains(t, grantTypes(t, f.url), client.TokenExchangeGrantType)
	assert.NotContains(t, grantTypes(t, f.url), "urn:ietf:params:oauth:grant-type:jwt-bearer")
	desk, billing := resourceServer(t, f.url, deskURL), resourceServer(t, f.url, billingURL)
	login := f.signIn(t)

	forDesk, err := f.source(t, login, deskURL, nil).Token()
	require.NoError(t, err)
	status, who := call(t, desk, forDesk.AccessToken)
	require.Equal(t, http.StatusOK, status, who)
	assert.Equal(t, subjectOf(t, f.loginFixture, login), who["user"])
	assert.Equal(t, []any{scopeRead}, who["scopes"])
	assert.Nil(t, who["act"])

	status, _ = call(t, billing, forDesk.AccessToken)
	assert.Equal(t, http.StatusUnauthorized, status, "the help desk's token is no use at billing")
	status, _ = call(t, desk, login)
	assert.Equal(t, http.StatusUnauthorized, status, "nor is the login token at the help desk")

	_, err = f.source(t, login, "https://unlisted.example", nil).Token()
	assert.ErrorContains(t, err, "invalid_target")
}

func TestTokenExchange_ListedAgentActsForTheUser(t *testing.T) {
	for name, listed := range map[string]bool{"listed": true, "not listed": false} {
		t.Run(name, func(t *testing.T) {
			f := newAgentFixture(t, "token_exchange:\n  own_tokens: true\n  agents: [another-agent]")
			if listed {
				// DCR picks the client_id after the server has started.
				f.cfg.TokenExchange.Agents[0] = f.clientID
			}
			agent := func(context.Context) (string, error) {
				_, tok := postToken(t, f.url, url.Values{"grant_type": {"client_credentials"}, "client_id": {f.clientID}, "client_secret": {f.secret}})
				return tok["access_token"].(string), nil
			}
			tok, err := f.source(t, f.signIn(t), deskURL, agent).Token()
			if !listed {
				require.ErrorContains(t, err, "may not act for a user")
				return
			}
			require.NoError(t, err)
			status, who := call(t, resourceServer(t, f.url, deskURL), tok.AccessToken)
			require.Equal(t, http.StatusOK, status, who)
			assert.NotEqual(t, f.clientID, who["user"])
			assert.Equal(t, map[string]any{"sub": f.clientID, "iss": f.url}, who["act"])
		})
	}
}

func TestTokenExchange_OffByDefault(t *testing.T) {
	f := newAgentFixture(t, "")
	assert.NotContains(t, grantTypes(t, f.url), client.TokenExchangeGrantType)
	_, err := f.source(t, f.signIn(t), deskURL, nil).Token()
	assert.ErrorContains(t, err, "unsupported_grant_type")
}

// The client's registered scope limits an exchange even when neither login
// flow is on. The issuer's token lists no scopes, so only the registration does.
func TestTokenExchange_RegisteredScopeIsTheLimit(t *testing.T) {
	key, pubPath := upstreamKey(t)
	srv := trustedIssuerServer(t, fmt.Sprintf("trusted_assertion_issuers:\n  - issuer: %s\n    public_key_path: %s\n", upstreamIdP, pubPath))
	id, secret := registerExchangeClient(t, srv.URL, scopeRead)
	for scope, want := range map[string]int{scopeRead: http.StatusOK, "admin": http.StatusBadRequest} {
		status, body := postToken(t, srv.URL, url.Values{
			"grant_type": {client.TokenExchangeGrantType}, "client_id": {id}, "client_secret": {secret}, "scope": {scope},
			"subject_token": {assertion(t, key, upstreamIdP, trustedTestIssuer)}, "subject_token_type": {apiauth.TokenTypeJWT},
		})
		assert.Equal(t, want, status, "%s: %v", scope, body)
	}
}
