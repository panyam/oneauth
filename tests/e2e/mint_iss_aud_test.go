package e2e_test

// A token from admin.MintResourceToken passes an APIMiddleware issuer and
// audience check once WithIssuer and WithAudience set the claims (issue 617).
//
// See: https://datatracker.ietf.org/doc/html/rfc7519#section-4.1.3 (aud)

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/panyam/oneauth/admin"
	"github.com/panyam/oneauth/apiauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMintResourceToken_PassesIssuerAndAudienceCheck(t *testing.T) {
	const secret = "copilot-secret"
	mw := &apiauth.APIMiddleware{
		JWTSecretKey: secret,
		JWTIssuer:    "http://app",
		JWTAudience:  "http://app/mcp",
	}
	srv := httptest.NewServer(mw.ValidateToken(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})))
	defer srv.Close()

	call := func(tok string) int {
		req, _ := http.NewRequest("POST", srv.URL+"/mcp", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := srv.Client().Do(req)
		require.NoError(t, err)
		resp.Body.Close()
		return resp.StatusCode
	}

	bare, err := admin.MintResourceToken("alice", "copilot", []byte(secret), nil, []string{"read"}, nil)
	require.NoError(t, err)
	assert.Equal(t, http.StatusUnauthorized, call(bare), "a token without iss and aud must fail the check")

	tok, err := admin.MintResourceToken("alice", "copilot", []byte(secret), nil, []string{"read"}, nil,
		admin.WithIssuer("http://app"), admin.WithAudience("http://app/mcp"))
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, call(tok))

	multi, err := admin.MintResourceToken("alice", "copilot", []byte(secret), nil, []string{"read"}, nil,
		admin.WithIssuer("http://app"), admin.WithAudience("http://other", "http://app/mcp"))
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, call(multi), "an aud array containing the expected audience must pass")

	wrong, err := admin.MintResourceToken("alice", "copilot", []byte(secret), nil, []string{"read"}, nil,
		admin.WithIssuer("http://app"), admin.WithAudience("http://other"))
	require.NoError(t, err)
	assert.Equal(t, http.StatusUnauthorized, call(wrong))
}
