package apiauth_test

// Exchanging an access token this AS issued (OneAuthConfig.ExchangeOwnTokens).
//
// See:
//   - RFC 8693 §2.1, §5: https://www.rfc-editor.org/rfc/rfc8693#section-5
//   - CWE-441 (confused deputy): https://cwe.mitre.org/data/definitions/441.html
//   - oneauth issue 619

import (
	"context"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/panyam/oneauth/admin"
	"github.com/panyam/oneauth/apiauth"
	"github.com/panyam/oneauth/core"
	"github.com/panyam/oneauth/keys"
)

const (
	deskURL    = "https://desk.example/mcp"
	billingURL = "https://billing.example/mcp"
)

type ownTokenAS struct {
	*apiAuthFixture
	signingKey []byte
}

// newOwnTokenAS is an AS where exchangeClient signs users in, and
// "other-client" is another registered client.
func newOwnTokenAS(t *testing.T, adjust func(*apiauth.OneAuthConfig)) *ownTokenAS {
	t.Helper()
	ks, apps := exchangeClientStores(t,
		core.AppRegistration{ClientID: exchangeClient},
		core.AppRegistration{ClientID: "other-client"},
		core.AppRegistration{ClientID: deskURL})
	key := []byte("own-token-as-signing-key-32-bytes")
	cfg := apiauth.OneAuthConfig{
		KeyStore: ks, AppStore: apps, SigningKey: key, SigningAlg: "HS256",
		Issuer: "https://as", Audience: "https://as/api", Blacklist: core.NewInMemoryBlacklist(),
		AllowedResources: []string{deskURL, billingURL}, ExchangeOwnTokens: true,
	}
	if adjust != nil {
		adjust(&cfg)
	}
	return &ownTokenAS{newAPIAuthFixture(cfg, nil), key}
}

func (a *ownTokenAS) login(t *testing.T, adjust func(*apiauth.CreateAccessTokenRequest)) string {
	t.Helper()
	req := &apiauth.CreateAccessTokenRequest{Subject: "maya", ClientID: exchangeClient, Scopes: []string{"tickets:read", "tickets:write"}}
	if adjust != nil {
		adjust(req)
	}
	tok, err := a.OneAuth.Issuer.CreateAccessToken(context.Background(), req)
	require.NoError(t, err)
	return tok.Token
}

func (a *ownTokenAS) exchange(t *testing.T, subject, client string, set url.Values) (int, map[string]any) {
	t.Helper()
	form := url.Values{
		"grant_type": {apiauth.TokenExchangeGrantType}, "subject_token": {subject},
		"subject_token_type": {apiauth.TokenTypeAccessToken}, "client_id": {client}, "client_secret": {exchangeSecret},
	}
	for k, v := range set {
		form[k] = v
	}
	return postForm(t, a, form)
}

func TestTokenExchange_OwnToken(t *testing.T) {
	as := newOwnTokenAS(t, nil)
	status, body := as.exchange(t, as.login(t, nil), exchangeClient, url.Values{"audience": {deskURL}, "scope": {"tickets:read"}})
	require.Equal(t, http.StatusOK, status, body)
	_, claims := parseUnverified(t, body["access_token"].(string))
	assert.Equal(t, "maya", claims["sub"])
	assert.Equal(t, deskURL, claims["aud"])
	assert.Equal(t, exchangeClient, claims["client_id"])
	assert.Equal(t, []any{"tickets:read"}, claims["scopes"])
}

func TestTokenExchange_OwnToken_OnlyItsHolder(t *testing.T) {
	as := newOwnTokenAS(t, nil)
	login := as.login(t, nil)
	status, body := as.exchange(t, login, "other-client", url.Values{"audience": {billingURL}})
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "invalid_request", body["error"])
	assert.Empty(t, body["access_token"])

	// The desk received a token for itself, so it may go on to billing.
	forDesk := as.login(t, func(r *apiauth.CreateAccessTokenRequest) { r.Audience = []string{deskURL} })
	status, body = as.exchange(t, forDesk, deskURL, url.Values{"audience": {billingURL}})
	assert.Equal(t, http.StatusOK, status, body)

	// A token with no client belongs to nobody the AS can check.
	status, _ = as.exchange(t, as.login(t, func(r *apiauth.CreateAccessTokenRequest) { r.ClientID = "" }), exchangeClient, nil)
	assert.Equal(t, http.StatusBadRequest, status)
}

func TestTokenExchange_OwnToken_NeverOutlivesTheOriginal(t *testing.T) {
	as := newOwnTokenAS(t, nil)
	soon := time.Now().Add(time.Minute).Truncate(time.Second)
	login := as.login(t, func(r *apiauth.CreateAccessTokenRequest) { r.NotAfter = soon })
	status, body := as.exchange(t, login, exchangeClient, url.Values{"audience": {deskURL}})
	require.Equal(t, http.StatusOK, status, body)
	_, claims := parseUnverified(t, body["access_token"].(string))
	assert.EqualValues(t, soon.Unix(), claims["exp"])
	assert.LessOrEqual(t, body["expires_in"], float64(60))
}

func TestTokenExchange_OwnToken_KeepsItsResourceWhenNoneIsAsked(t *testing.T) {
	as := newOwnTokenAS(t, nil)
	login := as.login(t, func(r *apiauth.CreateAccessTokenRequest) { r.Audience = []string{deskURL} })
	status, body := as.exchange(t, login, exchangeClient, nil)
	require.Equal(t, http.StatusOK, status, body)
	_, claims := parseUnverified(t, body["access_token"].(string))
	assert.Equal(t, deskURL, claims["aud"], "not the AS's default audience")
}

func TestTokenExchange_OwnToken_Refusals(t *testing.T) {
	as := newOwnTokenAS(t, nil)
	sign := func(key string, claims jwt.MapClaims) string {
		base := jwt.MapClaims{"iss": "https://as", "sub": "maya", "type": "access", "client_id": exchangeClient, "scopes": []string{"admin"}, "exp": time.Now().Add(time.Minute).Unix()}
		for k, v := range claims {
			base[k] = v
		}
		s, err := jwt.NewWithClaims(jwt.SigningMethodHS256, base).SignedString([]byte(key))
		require.NoError(t, err)
		return s
	}
	require.NotEmpty(t, sign(string(as.signingKey), nil))
	revoked := as.login(t, nil)
	_, rc := parseUnverified(t, revoked)
	require.NoError(t, as.OneAuth.Blacklist.Revoke(rc["jti"].(string), time.Now().Add(time.Hour)))

	for name, token := range map[string]string{
		"app-signed with no kid":         sign(exchangeSecret, nil),
		"signed by nobody we know":       sign("a-key-this-server-has-never-seen", nil),
		"revoked":                        revoked,
		"expired":                        sign(string(as.signingKey), jwt.MapClaims{"exp": time.Now().Add(-time.Minute).Unix()}),
		"another issuer":                 sign(string(as.signingKey), jwt.MapClaims{"iss": "https://other"}),
		"a session, not an access token": sign(string(as.signingKey), jwt.MapClaims{"type": "session"}),
		"not a JWT":                      "opaque",
	} {
		t.Run(name, func(t *testing.T) {
			status, body := as.exchange(t, token, exchangeClient, url.Values{"audience": {deskURL}})
			assert.Equal(t, http.StatusBadRequest, status)
			assert.Equal(t, "invalid_request", body["error"])
			assert.Empty(t, body["access_token"])
		})
	}
}

// An app signs its own resource tokens with its registered secret, about any
// user and with any scopes, and a resource server that trusts the app accepts
// them. The AS must not reissue one, which would turn the app's claim into the
// AS's.
func TestTokenExchange_OwnToken_RefusesAnAppSignedToken(t *testing.T) {
	as := newOwnTokenAS(t, nil)
	const app, secret = "signing-app", "signing-app-secret-of-32-bytes-ok"
	_, err := as.OneAuth.AppStore.SaveApp(context.Background(), &core.SaveAppRequest{App: &core.AppRegistration{ClientID: app, TokenEndpointAuthMethod: "client_secret_post"}})
	require.NoError(t, err)
	_, err = as.OneAuth.KeyStore.PutKey(context.Background(), &keys.PutKeyRequest{Record: &keys.KeyRecord{ClientID: app, Key: []byte(secret), Algorithm: "HS256"}})
	require.NoError(t, err)
	token, err := admin.MintResourceToken("maya", app, []byte(secret), nil, []string{"admin"}, nil, admin.WithIssuer("https://as"), admin.WithAudience("https://as/api"))
	require.NoError(t, err)
	_, err = as.OneAuth.Validator.ValidateToken(context.Background(), &apiauth.ValidateTokenRequest{Token: token})
	require.NoError(t, err, "the same token is fine at a resource server")

	status, body := as.exchange(t, token, app, url.Values{"audience": {deskURL}, "client_secret": {secret}})
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "invalid_request", body["error"])
	assert.Empty(t, body["access_token"])
}

func TestTokenExchange_OwnToken_OffByDefault(t *testing.T) {
	as := newOwnTokenAS(t, func(c *apiauth.OneAuthConfig) { c.ExchangeOwnTokens = false })
	status, body := as.exchange(t, as.login(t, nil), exchangeClient, nil)
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "unsupported_grant_type", body["error"])

	env := newJwtBearerTestEnv(t)
	status, body = env.exchange(t, nil, map[string]string{"subject_token_type": apiauth.TokenTypeAccessToken})
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "invalid_request", body["error"])
}
