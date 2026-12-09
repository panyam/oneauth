package apiauth_test

// A public client (token_endpoint_auth_method none, such as an MCP client
// registered through DCR) revokes its own token with client_id alone.
// RFC 7009 §2.1 has the server authenticate confidential clients only; the
// ownership check still applies (issue 598).
//
// See: https://www.rfc-editor.org/rfc/rfc7009#section-2.1
// See: https://github.com/panyam/oneauth/issues/598

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/panyam/oneauth/apiauth"
	"github.com/panyam/oneauth/core"
	"github.com/panyam/oneauth/keys"
)

func setupPublicRevocation(t *testing.T) (*apiauth.RevocationHandler, core.RefreshTokenStore) {
	t.Helper()
	ctx := context.Background()
	apps := core.NewInMemoryAppStore()
	for id, method := range map[string]string{"public-app": "none", "other-public-app": "none", "secret-app": "client_secret_basic"} {
		_, err := apps.SaveApp(ctx, &core.SaveAppRequest{App: &core.AppRegistration{ClientID: id, TokenEndpointAuthMethod: method}})
		require.NoError(t, err)
	}
	refresh := newInMemoryRefreshStore()
	oa := apiauth.NewOneAuth(apiauth.OneAuthConfig{
		KeyStore: keys.NewInMemoryKeyStore(), AppStore: apps, Blacklist: core.NewInMemoryBlacklist(), RefreshStore: refresh,
		SigningKey: []byte("revocation-test-secret-32chars-m!"), SigningAlg: "HS256", Issuer: "test-issuer",
	})
	return oa.RevocationHTTPHandler(), refresh
}

func revokeAs(t *testing.T, h http.Handler, token, clientID string) *httptest.ResponseRecorder {
	t.Helper()
	form := url.Values{"token": {token}, "token_type_hint": {"refresh_token"}, "client_id": {clientID}}
	req := httptest.NewRequest(http.MethodPost, "/oauth/revoke", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

func refreshFor(t *testing.T, store core.RefreshTokenStore, clientID string) string {
	t.Helper()
	resp, err := store.CreateRefreshToken(context.Background(), &core.CreateRefreshTokenRequest{Subject: "user-1", ClientID: clientID})
	require.NoError(t, err)
	return resp.Token.Token
}

func isRevoked(t *testing.T, store core.RefreshTokenStore, token string) bool {
	t.Helper()
	resp, err := store.GetRefreshToken(context.Background(), &core.GetRefreshTokenRequest{Token: token})
	require.NoError(t, err)
	return resp.Token.Revoked
}

func TestRevocation_PublicClientRevokesItsOwnToken(t *testing.T) {
	h, refresh := setupPublicRevocation(t)
	token := refreshFor(t, refresh, "public-app")
	rr := revokeAs(t, h, token, "public-app")
	assert.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	assert.True(t, isRevoked(t, refresh, token))
}

func TestRevocation_PublicClientCannotRevokeAnotherClientsToken(t *testing.T) {
	h, refresh := setupPublicRevocation(t)
	token := refreshFor(t, refresh, "other-public-app")
	rr := revokeAs(t, h, token, "public-app")
	assert.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
	assert.Contains(t, rr.Body.String(), "not issued to this client")
	assert.False(t, isRevoked(t, refresh, token))
}

// client_id alone is enough only for a client registered as public. A
// confidential client, or one nobody registered, still has to
// authenticate.
func TestRevocation_ClientIDAloneStillNeedsAPublicRegistration(t *testing.T) {
	h, refresh := setupPublicRevocation(t)
	for _, id := range []string{"secret-app", "nobody"} {
		token := refreshFor(t, refresh, id)
		rr := revokeAs(t, h, token, id)
		assert.Equal(t, http.StatusUnauthorized, rr.Code, id)
		assert.Contains(t, rr.Body.String(), "invalid_client", id)
		assert.False(t, isRevoked(t, refresh, token), id)
	}
}
