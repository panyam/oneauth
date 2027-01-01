package main

import (
	"encoding/json"
	"net/http"
	"net/url"
	"testing"

	"github.com/panyam/oneauth/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The server publishes its signing key in the JWKS, and stores it under
// issuerClientID. Neither may work as a client's credentials.
//
// See: https://cwe.mitre.org/data/definitions/287.html
func TestPublishedSigningKeyIsNotAClientSecret(t *testing.T) {
	srv := trustedIssuerServer(t, "")
	resp, err := http.Get(srv.URL + "/.well-known/jwks.json")
	require.NoError(t, err)
	defer resp.Body.Close()
	var set struct{ Keys []utils.JWK }
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&set))
	require.NotEmpty(t, set.Keys)
	for _, k := range set.Keys {
		pub, _, err := utils.JWKToPublicKey(k)
		require.NoError(t, err)
		pem, err := utils.EncodePublicKeyPEM(pub)
		require.NoError(t, err)
		status, body := postToken(t, srv.URL, url.Values{
			"grant_type": {"client_credentials"}, "client_id": {issuerClientID}, "client_secret": {string(pem)}, "scope": {"admin"},
		})
		assert.Equal(t, http.StatusUnauthorized, status)
		assert.Equal(t, "invalid_client", body["error"])
		assert.Empty(t, body["access_token"])
	}
}
