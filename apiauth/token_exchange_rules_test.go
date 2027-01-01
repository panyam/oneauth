package apiauth_test

// Who may exchange a token, and what the new one may hold.
//
// See:
//   - RFC 8693 §2.1, §2.2.2, §5: https://www.rfc-editor.org/rfc/rfc8693
//   - RFC 9700 §2.3: https://www.rfc-editor.org/rfc/rfc9700#section-2.3
//   - CWE-269: https://cwe.mitre.org/data/definitions/269.html
//   - oneauth issues 619 and 333

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/panyam/oneauth/apiauth"
	"github.com/panyam/oneauth/core"
	"github.com/panyam/oneauth/keys"
)

const (
	exchangeClient = "exchange-client"
	exchangeSecret = "exchange-client-secret-of-32-byte"
)

// exchangeClientStores registers each app with exchangeSecret. An app with no
// auth method gets client_secret_post.
func exchangeClientStores(t *testing.T, apps ...core.AppRegistration) (keys.KeyStorage, core.AppRegistrationStore) {
	t.Helper()
	ks, store := keys.NewInMemoryKeyStore(), core.NewInMemoryAppStore()
	for _, app := range apps {
		if app.TokenEndpointAuthMethod == "" {
			app.TokenEndpointAuthMethod = "client_secret_post"
		}
		_, err := store.SaveApp(context.Background(), &core.SaveAppRequest{App: &app})
		require.NoError(t, err)
		_, err = ks.PutKey(context.Background(), &keys.PutKeyRequest{Record: &keys.KeyRecord{ClientID: app.ClientID, Key: []byte(exchangeSecret), Algorithm: "HS256"}})
		require.NoError(t, err)
	}
	return ks, store
}

func asExchangeClient(form url.Values) {
	form.Set("client_id", exchangeClient)
	form.Set("client_secret", exchangeSecret)
}

// exchange trades a token from the env's IdP as exchangeClient. set changes
// form values, and an empty one removes the parameter.
func (e *jwtBearerTestEnv) exchange(t *testing.T, claims jwt.MapClaims, set map[string]string) (int, map[string]any) {
	t.Helper()
	form := url.Values{
		"grant_type":         {apiauth.TokenExchangeGrantType},
		"subject_token":      {e.mintAssertion(t, claims)},
		"subject_token_type": {apiauth.TokenTypeJWT},
	}
	asExchangeClient(form)
	for k, v := range set {
		if v == "" {
			form.Del(k)
		} else {
			form.Set(k, v)
		}
	}
	return postForm(t, e.apiAuth, form)
}

func (e *jwtBearerTestEnv) register(t *testing.T, app core.AppRegistration) {
	t.Helper()
	_, err := e.apiAuth.OneAuth.AppStore.SaveApp(context.Background(), &core.SaveAppRequest{App: &app})
	require.NoError(t, err)
	_, err = e.apiAuth.OneAuth.KeyStore.PutKey(context.Background(), &keys.PutKeyRequest{Record: &keys.KeyRecord{ClientID: app.ClientID, Key: []byte(exchangeSecret), Algorithm: "HS256"}})
	require.NoError(t, err)
}

func TestTokenExchange_ClientMustProveItself(t *testing.T) {
	env := newJwtBearerTestEnv(t)
	env.register(t, core.AppRegistration{ClientID: "public", TokenEndpointAuthMethod: "none", Scope: "read"})
	for name, set := range map[string]map[string]string{
		"no client at all":       {"client_id": "", "client_secret": ""},
		"client_id alone":        {"client_secret": ""},
		"wrong secret":           {"client_secret": "wrong"},
		"unregistered client":    {"client_id": "nobody"},
		"public client":          {"client_id": "public"},
		"public client_id alone": {"client_id": "public", "client_secret": ""},
	} {
		t.Run(name, func(t *testing.T) {
			status, body := env.exchange(t, nil, set)
			assert.Equal(t, http.StatusUnauthorized, status)
			assert.Equal(t, "invalid_client", body["error"])
			assert.Empty(t, body["access_token"])
		})
	}

	status, body := env.exchange(t, nil, nil)
	require.Equal(t, http.StatusOK, status, body)
	_, claims := parseUnverified(t, body["access_token"].(string))
	assert.Equal(t, exchangeClient, claims["client_id"], "the new token names the client that exchanged for it")
}

func TestTokenExchange_Scopes(t *testing.T) {
	const registered, unregistered = exchangeClient, "no-scopes"
	for name, tc := range map[string]struct {
		client    string
		token     jwt.MapClaims
		requested string
		want      string // granted scope, or "" when refused
		refused   bool
	}{
		"within both":                              {registered, jwt.MapClaims{"scope": "read write"}, "read", "read", false},
		"not in the subject token":                 {registered, jwt.MapClaims{"scope": "read"}, "read write", "", true},
		"in the token but not registered":          {registered, jwt.MapClaims{"scope": "read admin"}, "admin", "", true},
		"none asked, gets the overlap":             {registered, jwt.MapClaims{"scope": "read admin"}, "", "read", false},
		"token lists none, registration limits":    {registered, nil, "write", "write", false},
		"token lists none, beyond registration":    {registered, nil, "admin", "", true},
		"client registered none, token limits":     {unregistered, jwt.MapClaims{"scope": "read"}, "read", "read", false},
		"client registered none, beyond the token": {unregistered, jwt.MapClaims{"scope": "read"}, "admin", "", true},
		"neither lists any":                        {unregistered, nil, "read", "", true},
		"neither lists any, none asked":            {unregistered, nil, "", "", false},
		"an empty scope claim is still a limit":    {registered, jwt.MapClaims{"scope": ""}, "read", "", true},
		"a scopes list":                            {registered, jwt.MapClaims{"scopes": []string{"read"}}, "write", "", true},
		"Entra's scp":                              {registered, jwt.MapClaims{"scp": "read"}, "write", "", true},
		"a malformed claim grants nothing":         {registered, jwt.MapClaims{"scope": 7}, "read", "", true},
	} {
		t.Run(name, func(t *testing.T) {
			env := newJwtBearerTestEnv(t)
			env.register(t, core.AppRegistration{ClientID: unregistered, TokenEndpointAuthMethod: "client_secret_post"})
			status, body := env.exchange(t, tc.token, map[string]string{"client_id": tc.client, "scope": tc.requested})
			if tc.refused {
				assert.Equal(t, http.StatusBadRequest, status)
				assert.Equal(t, "invalid_scope", body["error"])
				assert.Empty(t, body["access_token"])
				return
			}
			require.Equal(t, http.StatusOK, status, body)
			got, _ := body["scope"].(string)
			assert.Equal(t, tc.want, got, "the response's scope")
			_, claims := parseUnverified(t, body["access_token"].(string))
			var scopes []string
			if list, ok := claims["scopes"].([]any); ok {
				for _, s := range list {
					scopes = append(scopes, s.(string))
				}
			}
			assert.Equal(t, tc.want, core.JoinScopes(scopes), "the token's own scopes")
		})
	}
}

func TestTokenExchange_AuthorizationDetails(t *testing.T) {
	detail := map[string]any{"type": "payment", "actions": []any{"pay"}, "limit": float64(10)}
	bigger := map[string]any{"type": "payment", "actions": []any{"pay"}, "limit": float64(1000)}
	for name, tc := range map[string]struct {
		types     []string
		token     jwt.MapClaims
		requested map[string]any
		ok        bool
	}{
		"the one in the token":              {nil, jwt.MapClaims{"authorization_details": []any{detail}}, detail, true},
		"a bigger one":                      {nil, jwt.MapClaims{"authorization_details": []any{detail}}, bigger, false},
		"token has none, type registered":   {[]string{"payment"}, nil, detail, true},
		"token has none, another type":      {[]string{"read"}, nil, detail, false},
		"token has none, none registered":   {nil, nil, detail, false},
		"in the token, type not registered": {[]string{"read"}, jwt.MapClaims{"authorization_details": []any{detail}}, detail, false},
	} {
		t.Run(name, func(t *testing.T) {
			env := newJwtBearerTestEnv(t)
			env.register(t, core.AppRegistration{ClientID: "rar", TokenEndpointAuthMethod: "client_secret_post", AuthorizationDetailsTypes: tc.types})
			raw, err := json.Marshal([]any{tc.requested})
			require.NoError(t, err)
			status, body := env.exchange(t, tc.token, map[string]string{"client_id": "rar", "authorization_details": string(raw)})
			if !tc.ok {
				assert.Equal(t, http.StatusBadRequest, status)
				assert.Equal(t, "invalid_authorization_details", body["error"])
				return
			}
			assert.Equal(t, http.StatusOK, status, body)
		})
	}
}
