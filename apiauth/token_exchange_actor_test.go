package apiauth_test

// An agent acting for a user: actor_token, may_act and the policy.
//
// See:
//   - RFC 8693 §1.1, §2.1, §4.1, §4.4: https://www.rfc-editor.org/rfc/rfc8693#section-4.1
//   - oneauth issue 333

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/panyam/oneauth/apiauth"
	"github.com/panyam/oneauth/core"
)

func allowAll(context.Context, *apiauth.TokenExchangePolicyRequest) (*apiauth.TokenExchangePolicyResponse, error) {
	return &apiauth.TokenExchangePolicyResponse{Allowed: true}, nil
}

// actFor exchanges the user's token as exchangeClient, with an actor token
// from the same IdP.
func (e *jwtBearerTestEnv) actFor(t *testing.T, user, actor jwt.MapClaims, set map[string]string) (int, map[string]any) {
	t.Helper()
	form := map[string]string{"actor_token": e.mintAssertion(t, actor), "actor_token_type": apiauth.TokenTypeJWT}
	for k, v := range set {
		form[k] = v
	}
	return e.exchange(t, user, form)
}

func TestTokenExchange_MayAct(t *testing.T) {
	bot := jwt.MapClaims{"sub": "bot", "client_id": "bot-client"}
	for name, tc := range map[string]struct {
		mayAct any
		ok     bool
	}{
		"names the actor":                {map[string]any{"sub": "bot"}, true},
		"names it with its issuer":       {map[string]any{"sub": "bot", "iss": "https://corp-idp.example.com"}, true},
		"names it with its client":       {map[string]any{"sub": "bot", "client_id": "bot-client"}, true},
		"names someone else":             {map[string]any{"sub": "other"}, false},
		"right sub from another issuer":  {map[string]any{"sub": "bot", "iss": "https://elsewhere.example"}, false},
		"right sub with another client":  {map[string]any{"sub": "bot", "client_id": "other"}, false},
		"a member we can't check":        {map[string]any{"sub": "bot", "department": "support"}, false},
		"no sub":                         {map[string]any{"iss": "https://corp-idp.example.com"}, false},
		"empty":                          {map[string]any{}, false},
		"a string":                       {"bot", false},
		"no claim at all, and no policy": {nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			env := newJwtBearerTestEnv(t)
			user := jwt.MapClaims{}
			if tc.mayAct != nil {
				user["may_act"] = tc.mayAct
			}
			status, body := env.actFor(t, user, bot, nil)
			if !tc.ok {
				assert.Equal(t, http.StatusBadRequest, status)
				assert.Equal(t, "invalid_request", body["error"])
				assert.Empty(t, body["access_token"])
				return
			}
			require.Equal(t, http.StatusOK, status, body)
			_, claims := parseUnverified(t, body["access_token"].(string))
			assert.Equal(t, "alice@corp.example.com", claims["sub"])
			assert.Equal(t, map[string]any{"sub": "bot", "iss": env.idpIssuer, "client_id": "bot-client"}, claims["act"])
			assert.NotContains(t, claims, "may_act")
		})
	}
}

func TestTokenExchange_MayActBindsEvenWithAPolicy(t *testing.T) {
	env := newJwtBearerTestEnvWith(t, func(c *apiauth.OneAuthConfig) { c.TokenExchangePolicy = allowAll })
	status, _ := env.actFor(t, jwt.MapClaims{"may_act": map[string]any{"sub": "other"}}, jwt.MapClaims{"sub": "bot"}, nil)
	assert.Equal(t, http.StatusBadRequest, status, "the policy can't overrule the user's issuer")
}

func TestTokenExchange_ActorToken_Refusals(t *testing.T) {
	env := newJwtBearerTestEnvWith(t, func(c *apiauth.OneAuthConfig) { c.TokenExchangePolicy = allowAll })
	for name, set := range map[string]map[string]string{
		"no type":                   {"actor_token_type": ""},
		"type without a token":      {"actor_token": ""},
		"a type we don't accept":    {"actor_token_type": "urn:ietf:params:oauth:token-type:saml2"},
		"own tokens are turned off": {"actor_token_type": apiauth.TokenTypeAccessToken},
		"garbage":                   {"actor_token": "garbage"},
		"from another issuer":       {"actor_token": env.mintAssertion(t, jwt.MapClaims{"iss": "https://evil.example"})},
		"for another server":        {"actor_token": env.mintAssertion(t, jwt.MapClaims{"aud": "https://elsewhere.example"})},
		"itself acted for":          {"actor_token": env.mintAssertion(t, jwt.MapClaims{"act": map[string]any{"sub": "x"}})},
	} {
		t.Run(name, func(t *testing.T) {
			status, body := env.actFor(t, nil, jwt.MapClaims{"sub": "bot"}, set)
			assert.Equal(t, http.StatusBadRequest, status)
			assert.Equal(t, "invalid_request", body["error"])
			assert.Empty(t, body["access_token"])
		})
	}
	status, body := env.actFor(t, nil, jwt.MapClaims{"sub": "bot"}, nil)
	assert.Equal(t, http.StatusOK, status, body)
}

func TestTokenExchange_ActorChain(t *testing.T) {
	env := newJwtBearerTestEnvWith(t, func(c *apiauth.OneAuthConfig) { c.TokenExchangePolicy = allowAll })
	first := map[string]any{"sub": "first"}

	_, body := env.actFor(t, jwt.MapClaims{"act": first}, jwt.MapClaims{"sub": "second"}, nil)
	_, claims := parseUnverified(t, body["access_token"].(string))
	assert.Equal(t, map[string]any{"sub": "second", "iss": env.idpIssuer, "act": first}, claims["act"], "newest outside")

	_, body = env.exchange(t, jwt.MapClaims{"act": first}, nil)
	_, claims = parseUnverified(t, body["access_token"].(string))
	assert.Equal(t, first, claims["act"], "an exchange with no actor keeps the earlier one")

	status, body := env.exchange(t, jwt.MapClaims{"act": "not-an-object"}, nil)
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "invalid_request", body["error"])

	full := map[string]any{"sub": "a"}
	for i := 1; i < core.MaxActorDepth; i++ {
		full = map[string]any{"sub": "a", "act": full}
	}
	status, body = env.exchange(t, jwt.MapClaims{"act": full}, nil)
	assert.Equal(t, http.StatusOK, status, body)
	status, _ = env.actFor(t, jwt.MapClaims{"act": full}, jwt.MapClaims{"sub": "one-more"}, nil)
	assert.Equal(t, http.StatusBadRequest, status)
}

func TestTokenExchange_Policy(t *testing.T) {
	var got *apiauth.TokenExchangePolicyRequest
	var resp *apiauth.TokenExchangePolicyResponse
	var fail error
	env := newJwtBearerTestEnvWith(t, func(c *apiauth.OneAuthConfig) {
		c.AllowedResources = []string{deskURL}
		c.TokenExchangePolicy = func(_ context.Context, r *apiauth.TokenExchangePolicyRequest) (*apiauth.TokenExchangePolicyResponse, error) {
			got = r
			return resp, fail
		}
	})
	ask := func() (int, map[string]any) {
		return env.actFor(t, nil, jwt.MapClaims{"sub": "bot"}, map[string]string{"audience": deskURL, "scope": "read"})
	}

	resp = &apiauth.TokenExchangePolicyResponse{Allowed: true}
	status, body := ask()
	require.Equal(t, http.StatusOK, status, body)
	assert.Equal(t, &apiauth.TokenExchangePolicyRequest{
		ClientID: exchangeClient, Subject: "alice@corp.example.com", SubjectIssuer: env.idpIssuer,
		Actor: &core.Actor{Subject: "bot", Issuer: env.idpIssuer}, ActorAdded: true, Audience: []string{deskURL},
		Scopes: []string{"read"}, RequestedTokenType: apiauth.TokenTypeAccessToken,
	}, got)

	resp = &apiauth.TokenExchangePolicyResponse{Reason: "bots can't read tickets"}
	status, body = ask()
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "invalid_request", body["error"])
	assert.Equal(t, "bots can't read tickets", body["error_description"])

	resp = nil
	status, _ = ask()
	assert.Equal(t, http.StatusBadRequest, status, "no answer is a refusal")

	resp, fail = &apiauth.TokenExchangePolicyResponse{Allowed: true}, errors.New("db password is hunter2")
	status, body = ask()
	assert.Equal(t, http.StatusInternalServerError, status)
	assert.Equal(t, "server_error", body["error"])
	assert.NotContains(t, body["error_description"], "hunter2")
	assert.Empty(t, body["access_token"])

	// It also runs with no actor.
	fail, resp, got = nil, &apiauth.TokenExchangePolicyResponse{}, nil
	status, _ = env.exchange(t, nil, nil)
	assert.Equal(t, http.StatusBadRequest, status)
	require.NotNil(t, got)
	assert.Nil(t, got.Actor)

	_, _ = env.exchange(t, jwt.MapClaims{"act": map[string]any{"sub": "earlier"}}, nil)
	assert.Equal(t, "earlier", got.Actor.Subject)
	assert.False(t, got.ActorAdded, "the earlier actor came with the user's token")
}

// The whole of issue 333 with the AS's own tokens: the user signed in, and the
// agent's client_credentials token says who the agent is.
func TestTokenExchange_OwnToken_AgentActsForUser(t *testing.T) {
	as := newOwnTokenAS(t, func(c *apiauth.OneAuthConfig) { c.TokenExchangePolicy = allowAll })
	agent := as.login(t, func(r *apiauth.CreateAccessTokenRequest) { r.Subject, r.Scopes = exchangeClient, nil })
	set := url.Values{"audience": {deskURL}, "actor_token": {agent}, "actor_token_type": {apiauth.TokenTypeAccessToken}}
	status, body := as.exchange(t, as.login(t, nil), exchangeClient, set)
	require.Equal(t, http.StatusOK, status, body)
	_, claims := parseUnverified(t, body["access_token"].(string))
	assert.Equal(t, "maya", claims["sub"])
	assert.Equal(t, map[string]any{"sub": exchangeClient, "iss": "https://as"}, claims["act"])

	// Another agent's token is no proof of who this client is.
	set.Set("actor_token", as.login(t, func(r *apiauth.CreateAccessTokenRequest) { r.Subject, r.ClientID = "other-client", "other-client" }))
	status, body = as.exchange(t, as.login(t, nil), exchangeClient, set)
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "invalid_request", body["error"])
}

func TestTokenExchange_IDJAG_RefusesAnActor(t *testing.T) {
	e := newIDJAGEnv(t)
	sign := func(extra jwt.MapClaims) string {
		_, claims := parseUnverified(t, e.mintIDToken(t))
		for k, v := range extra {
			claims[k] = v
		}
		s, err := jwt.NewWithClaims(jwt.SigningMethodRS256, claims).SignedString(e.loginKey)
		require.NoError(t, err)
		return s
	}
	form := url.Values{
		"grant_type": {apiauth.TokenExchangeGrantType}, "subject_token": {sign(nil)},
		"subject_token_type": {apiauth.TokenTypeIDToken}, "requested_token_type": {apiauth.TokenTypeIDJAG},
		"audience": {e.rsASIssuer}, "client_id": {e.mcpClientID}, "client_secret": {exchangeSecret},
	}
	status, body := postForm(t, e.idpAuth, form)
	require.Equal(t, http.StatusOK, status, body)
	form.Set("subject_token", sign(jwt.MapClaims{"act": map[string]any{"sub": "bot"}}))
	status, body = postForm(t, e.idpAuth, form)
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "invalid_request", body["error"])
}
