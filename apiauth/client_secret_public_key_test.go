package apiauth_test

// A public key is never a client secret. The KeyStore holds both, and the
// secret check used to compare the presented secret with whatever was stored,
// so the AS's own public key, which anyone can read in the JWKS, worked as the
// secret of the client_id it is stored under.
//
// See:
//   - RFC 6749 §2.3.1: https://www.rfc-editor.org/rfc/rfc6749#section-2.3.1
//   - CWE-287: https://cwe.mitre.org/data/definitions/287.html

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/panyam/oneauth/apiauth"
	"github.com/panyam/oneauth/keys"
	"github.com/panyam/oneauth/utils"
)

func TestClientSecret_PublicKeyIsNeverASecret(t *testing.T) {
	_, rsaPEM, err := utils.GenerateRSAKeyPair(2048)
	require.NoError(t, err)
	_, ecPEM, err := utils.GenerateECDSAKeyPair()
	require.NoError(t, err)

	for name, tc := range map[string]struct {
		alg       string
		key       []byte
		presented string
		want      bool
	}{
		"RS256 public key":                     {"RS256", rsaPEM, string(rsaPEM), false},
		"PS256 public key":                     {"PS256", rsaPEM, string(rsaPEM), false},
		"ES256 public key":                     {"ES256", ecPEM, string(ecPEM), false},
		"public key saved with no algorithm":   {"", rsaPEM, string(rsaPEM), false},
		"public key saved as HS256":            {"HS256", ecPEM, string(ecPEM), false},
		"algorithm this build doesn't know":    {"EdDSA", []byte("some-bytes"), "some-bytes", false},
		"empty stored secret, empty presented": {"HS256", []byte{}, "", false},
		"shared secret":                        {"HS256", []byte("a-shared-secret-of-32-bytes-long"), "a-shared-secret-of-32-bytes-long", true},
		"shared secret with no algorithm":      {"", []byte("a-shared-secret-of-32-bytes-long"), "a-shared-secret-of-32-bytes-long", true},
	} {
		t.Run(name, func(t *testing.T) {
			ks := keys.NewInMemoryKeyStore()
			_, err := ks.PutKey(context.Background(), &keys.PutKeyRequest{Record: &keys.KeyRecord{ClientID: "c", Key: tc.key, Algorithm: tc.alg}})
			require.NoError(t, err)

			_, authErr := apiauth.NewClientAuthenticator(ks).AuthenticateClient(context.Background(),
				&apiauth.AuthenticateClientRequest{ClientID: "c", ClientSecret: tc.presented})
			assert.Equal(t, tc.want, authErr == nil, "ClientAuthenticator: %v", authErr)

			issuer := apiauth.NewJWTIssuer(apiauth.JWTIssuerConfig{
				SigningKey: []byte("issuer-signing-secret-of-32-bytes"), SigningAlg: "HS256", ClientKeyLookup: ks,
			})
			_, ccErr := issuer.ClientCredentials(context.Background(),
				&apiauth.ClientCredentialsRequest{ClientID: "c", ClientSecret: tc.presented, Scopes: []string{"admin"}})
			assert.Equal(t, tc.want, ccErr == nil, "ClientCredentials: %v", ccErr)
		})
	}
}
