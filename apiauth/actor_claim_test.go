package apiauth_test

// The RFC 8693 §4.1 act claim from issuance to the resource server, by local
// validation and by introspection.
//
// See: https://www.rfc-editor.org/rfc/rfc8693#section-4.1

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/panyam/oneauth/apiauth"
	"github.com/panyam/oneauth/core"
	"github.com/panyam/oneauth/keys"
)

const actorTestSecret = "actor-claim-secret-of-32-bytes-ok"

func newActorClaimAS(t *testing.T) *apiauth.OneAuth {
	t.Helper()
	ks := keys.NewInMemoryKeyStore()
	_, err := ks.PutKey(context.Background(), &keys.PutKeyRequest{Record: &keys.KeyRecord{ClientID: "rs", Key: []byte("rs-secret-of-at-least-32-bytes-ok"), Algorithm: "HS256"}})
	require.NoError(t, err)
	return apiauth.NewOneAuth(apiauth.OneAuthConfig{
		SigningKey: []byte(actorTestSecret), SigningAlg: "HS256", Issuer: "https://as", KeyStore: ks,
	})
}

func TestActorClaim_RoundTrips(t *testing.T) {
	oa := newActorClaimAS(t)
	want := &core.Actor{Subject: "desk", Issuer: "https://as", Act: &core.Actor{Subject: "agent"}}
	tok, err := oa.Issuer.CreateAccessToken(context.Background(), &apiauth.CreateAccessTokenRequest{
		Subject: "maya", Actor: want, Audience: []string{"https://billing"},
	})
	require.NoError(t, err)

	resp, err := oa.Validator.ValidateToken(context.Background(), &apiauth.ValidateTokenRequest{Token: tok.Token})
	require.NoError(t, err)
	assert.Equal(t, "maya", resp.Info.Subject)
	assert.Equal(t, want, resp.Info.Actor)
	assert.Equal(t, []string{"https://billing"}, resp.Info.Audience)

	srv := httptest.NewServer(oa.IntrospectionHTTPHandler())
	defer srv.Close()
	iv := &apiauth.IntrospectionValidator{IntrospectionURL: srv.URL, ClientID: "rs", ClientSecret: "rs-secret-of-at-least-32-bytes-ok"}
	got, err := iv.Validate(tok.Token)
	require.NoError(t, err)
	assert.Equal(t, want, got.Act, "a server that introspects sees the same actor")
}

func TestActorClaim_AbsentAndMalformed(t *testing.T) {
	oa := newActorClaimAS(t)
	tok, err := oa.Issuer.CreateAccessToken(context.Background(), &apiauth.CreateAccessTokenRequest{Subject: "maya"})
	require.NoError(t, err)
	resp, err := oa.Validator.ValidateToken(context.Background(), &apiauth.ValidateTokenRequest{Token: tok.Token})
	require.NoError(t, err)
	assert.Nil(t, resp.Info.Actor)
	assert.NotContains(t, resp.Info.CustomClaims, "act")

	bad, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"iss": "https://as", "sub": "maya", "type": "access", "exp": time.Now().Add(time.Minute).Unix(), "act": "agent",
	}).SignedString([]byte(actorTestSecret))
	require.NoError(t, err)
	resp, err = oa.Validator.ValidateToken(context.Background(), &apiauth.ValidateTokenRequest{Token: bad})
	require.NoError(t, err)
	assert.Nil(t, resp.Info.Actor)
	assert.Equal(t, "agent", resp.Info.CustomClaims["act"], "the raw claim is still readable")
}

func TestCreateAccessToken_NotAfter(t *testing.T) {
	oa := newActorClaimAS(t)
	create := func(notAfter time.Time) (*apiauth.CreateAccessTokenResponse, error) {
		return oa.Issuer.CreateAccessToken(context.Background(), &apiauth.CreateAccessTokenRequest{Subject: "maya", NotAfter: notAfter})
	}
	full, err := create(time.Time{})
	require.NoError(t, err)

	soon := time.Now().Add(time.Minute).Truncate(time.Second)
	capped, err := create(soon)
	require.NoError(t, err)
	assert.Equal(t, soon, capped.ExpiresAt)
	assert.InDelta(t, 60, capped.ExpiresIn, 2)

	later, err := create(time.Now().Add(1000 * time.Hour))
	require.NoError(t, err)
	assert.Equal(t, full.ExpiresIn, later.ExpiresIn, "NotAfter never lengthens a token")

	_, err = create(time.Now().Add(-time.Second))
	assert.Error(t, err)
}

func TestActor_JSONOmitsWhatIsUnset(t *testing.T) {
	b, err := json.Marshal(&core.Actor{Subject: "agent"})
	require.NoError(t, err)
	assert.JSONEq(t, `{"sub":"agent"}`, string(b))
}
