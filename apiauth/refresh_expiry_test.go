package apiauth_test

// OneAuthConfig.RefreshExpiry sets how long a new refresh token lives, on
// every grant that issues one, with 7 days as the default (issue 598).
// agni's MCP clients want about a month between sign-ins.
//
// See: https://www.rfc-editor.org/rfc/rfc9700#section-4.14.2
// See: https://github.com/panyam/oneauth/issues/598

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/panyam/oneauth/apiauth"
	"github.com/panyam/oneauth/core"
	"github.com/panyam/oneauth/stores/fs"
)

const month = 30 * 24 * time.Hour

func assertRefreshExpiresIn(t *testing.T, store core.RefreshTokenStore, token string, want time.Duration) {
	t.Helper()
	got, err := store.GetRefreshToken(context.Background(), &core.GetRefreshTokenRequest{Token: token})
	require.NoError(t, err)
	d := time.Until(got.Token.ExpiresAt)
	assert.InDelta(t, want.Seconds(), d.Seconds(), 60, "refresh token expires in %s, want %s", d.Round(time.Second), want)
}

func TestRefreshExpiry_CodeGrant(t *testing.T) {
	for name, tc := range map[string]struct {
		configured, want time.Duration
	}{"default": {0, core.TokenExpiryRefreshToken}, "a month": {month, month}} {
		t.Run(name, func(t *testing.T) {
			codes := core.NewInMemoryAuthorizationCodeStore()
			refresh := fs.NewFSRefreshTokenStore(t.TempDir())
			fx := newAPIAuthFixture(apiauth.OneAuthConfig{
				SigningKey: []byte("authcode-test-secret-32chars-min!"), SigningAlg: "HS256", Issuer: "test-issuer",
				RefreshStore: refresh, AuthorizationCodeStore: codes, RefreshExpiry: tc.configured,
			}, nil)
			seedAuthCode(t, codes, "code-1")
			status, body := redeemCode(t, fx)
			require.Equal(t, http.StatusOK, status, body)
			assertRefreshExpiresIn(t, refresh, body["refresh_token"].(string), tc.want)
		})
	}
}

func TestRefreshExpiry_PasswordGrant(t *testing.T) {
	fx, refresh, _, tmpDir := setupAPIAuthTest(t)
	defer cleanupAPIAuthTest(t, tmpDir)
	fx.OneAuth.RefreshExpiry = month

	body, _ := json.Marshal(map[string]string{"grant_type": "password", "username": "apitest@example.com", "password": "password123"})
	req := httptest.NewRequest(http.MethodPost, "/api/login", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	fx.ServeHTTP(rr, req)
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	var pair core.TokenPair
	require.NoError(t, json.NewDecoder(rr.Body).Decode(&pair))
	assertRefreshExpiresIn(t, refresh, pair.RefreshToken, month)
}
