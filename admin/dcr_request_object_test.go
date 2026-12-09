package admin_test

// require_signed_request_object and request_object_signing_alg in DCR
// (RFC 9101 §10.5, OIDC Registration §2, issue 338). A client may ask to
// be held to signed request objects and pin their algorithm, but only
// where the AS verifies request objects at all.
//
// See: https://www.rfc-editor.org/rfc/rfc9101#section-10.5
// See: https://openid.net/specs/openid-connect-registration-1_0.html#ClientMetadata

import (
	"context"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/panyam/oneauth/admin"
	"github.com/panyam/oneauth/keys"
)

const jarClient = `{"client_name":"jar","redirect_uris":["https://rp.example/cb"],"grant_types":["authorization_code"],"require_signed_request_object":true,"request_object_signing_alg":"%s"}`

func jarRegistrar(algs ...string) *admin.AppRegistrar {
	r := admin.NewAppRegistrar(keys.NewInMemoryKeyStore(), admin.NewNoAuth())
	r.IssuerBaseURL = "http://example.com"
	r.RequestObjectSigningAlgs = algs
	return r
}

func TestDCR_RequestObjectMetadataIsStoredAndEchoed(t *testing.T) {
	r := jarRegistrar("PS256", "ES256")
	code, resp := registerWith(t, r, sprintf(jarClient, "ES256"))
	require.Equal(t, http.StatusCreated, code, resp)
	assert.Equal(t, true, resp["require_signed_request_object"])
	assert.Equal(t, "ES256", resp["request_object_signing_alg"])
	stored := storedApp(t, r, resp)
	assert.True(t, stored.RequireSignedRequestObject)
	assert.Equal(t, "ES256", stored.RequestObjectSigningAlg)

	clientID, token := resp["client_id"].(string), resp["registration_access_token"].(string)
	read, err := r.GetRegistration(context.Background(), &admin.GetRegistrationRequest{ClientID: clientID, AccessToken: token})
	require.NoError(t, err)
	assert.True(t, read.Registration.RequireSignedRequestObject)
	assert.Equal(t, "ES256", read.Registration.RequestObjectSigningAlg)
}

func TestDCR_RequestObjectAlgTheASDoesNotVerifyIsRefused(t *testing.T) {
	for _, alg := range []string{"RS256", "none", "HS256"} {
		code, resp := registerWith(t, jarRegistrar("PS256", "ES256"), sprintf(jarClient, alg))
		assert.Equal(t, http.StatusBadRequest, code, alg)
		assert.Equal(t, "invalid_client_metadata", resp["error"], alg)
	}
}

// Without request objects on, a client can't be held to them: every one of
// its authorization requests would fail.
func TestDCR_RequireSignedRequestObjectIsRefusedWhenJAROff(t *testing.T) {
	code, resp := registerWith(t, jarRegistrar(), `{"client_name":"jar","redirect_uris":["https://rp.example/cb"],"grant_types":["authorization_code"],"require_signed_request_object":true}`)
	assert.Equal(t, http.StatusBadRequest, code)
	assert.Equal(t, "invalid_client_metadata", resp["error"])
}

// RFC 7591 §2 lets the server ignore metadata it doesn't support. With
// request objects off, request_object_signing_alg is dropped rather than
// refused, so a client that always sends it still registers, as before
// issue 338. The OIDF Dynamic OP plan's clients do.
//
// See: https://www.rfc-editor.org/rfc/rfc7591#section-2
func TestDCR_RequestObjectAlgIsIgnoredWhenJAROff(t *testing.T) {
	r := jarRegistrar()
	code, resp := registerWith(t, r, `{"client_name":"jar","redirect_uris":["https://rp.example/cb"],"grant_types":["authorization_code"],"request_object_signing_alg":"RS256"}`)
	require.Equal(t, http.StatusCreated, code, resp)
	assert.Nil(t, resp["request_object_signing_alg"], "not echoed, since it isn't honored")
	assert.Empty(t, storedApp(t, r, resp).RequestObjectSigningAlg)
}

// RFC 7592 PUT replaces the metadata and checks it the same way.
func TestDCR_RequestObjectMetadataUpdates(t *testing.T) {
	r := jarRegistrar("PS256", "ES256")
	code, resp := registerWith(t, r, sprintf(jarClient, "ES256"))
	require.Equal(t, http.StatusCreated, code, resp)
	clientID, token := resp["client_id"].(string), resp["registration_access_token"].(string)
	ctx := context.Background()
	md := &admin.DCRRequest{ClientID: clientID, ClientName: "jar", RedirectURIs: []string{"https://rp.example/cb"},
		GrantTypes: []string{"authorization_code"}, RequireSignedRequestObject: true}

	md.RequestObjectSigningAlg = "none"
	_, err := r.UpdateRegistration(ctx, &admin.UpdateRegistrationRequest{ClientID: clientID, AccessToken: token, Metadata: md})
	assert.ErrorIs(t, err, admin.ErrInvalidClientMetadata)

	md.RequestObjectSigningAlg = "PS256"
	md.RequireSignedRequestObject = false
	updated, err := r.UpdateRegistration(ctx, &admin.UpdateRegistrationRequest{ClientID: clientID, AccessToken: token, Metadata: md})
	require.NoError(t, err)
	assert.Equal(t, "PS256", updated.Registration.RequestObjectSigningAlg)
	assert.False(t, updated.Registration.RequireSignedRequestObject)
	stored := storedApp(t, r, map[string]any{"client_id": clientID})
	assert.Equal(t, "PS256", stored.RequestObjectSigningAlg)
	assert.False(t, stored.RequireSignedRequestObject)
}
