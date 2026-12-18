// Package mint checks that mcpkit's ext/auth JWTValidator accepts a token
// from admin.MintResourceToken. The app signs on behalf of a user and serves
// its public key through keys.JWKSHandler, as chakra's copilot example does
// (issue 617).
package mint

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/panyam/mcpkit/ext/auth"
	"github.com/panyam/oneauth/admin"
	"github.com/panyam/oneauth/keys"
	"github.com/panyam/oneauth/utils"
)

// See: https://datatracker.ietf.org/doc/html/rfc9068#section-4 (iss and aud checks)
func TestMcpkitJWTValidator_AcceptsMintedToken(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM, err := utils.EncodePublicKeyPEM(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	ks := keys.NewInMemoryKeyStore()
	if _, err := ks.PutKey(context.Background(), &keys.PutKeyRequest{Record: &keys.KeyRecord{ClientID: "copilot", Key: pubPEM, Algorithm: "RS256"}}); err != nil {
		t.Fatal(err)
	}
	app := httptest.NewServer(&keys.JWKSHandler{KeyStore: ks})
	defer app.Close()
	issuer, audience := app.URL, app.URL+"/mcp"

	v := auth.NewJWTValidator(auth.JWTConfig{JWKSURL: app.URL + "/.well-known/jwks.json", Issuer: issuer, Audience: audience})
	v.Start()
	validate := func(tok string) error {
		r := httptest.NewRequest(http.MethodPost, audience, nil)
		r.Header.Set("Authorization", "Bearer "+tok)
		return v.Validate(r)
	}

	bare, err := admin.MintResourceToken("alice", "copilot", key, nil, []string{"read"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := validate(bare); err == nil {
		t.Error("token without iss and aud passed mcpkit's issuer and audience check")
	}

	tok, err := admin.MintResourceToken("alice", "copilot", key, nil, []string{"read"}, nil,
		admin.WithIssuer(issuer), admin.WithAudience(audience))
	if err != nil {
		t.Fatal(err)
	}
	if err := validate(tok); err != nil {
		t.Errorf("mcpkit rejected a token with iss and aud: %v", err)
	}
}
