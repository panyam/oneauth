package apiauth_test

// JWT-secured authorization requests (RFC 9101, issue 338): a client sends
// its authorization request as a signed JWT in `request`, at PAR or at
// /authorize, and the server uses the verified JWT's parameters alone.
//
// References:
//   - RFC 9101 §4, §5, §6 (https://www.rfc-editor.org/rfc/rfc9101)
//   - RFC 9101 §10.5 require_signed_request_object (https://www.rfc-editor.org/rfc/rfc9101#section-10.5)
//   - RFC 9126 §3, request objects at PAR (https://www.rfc-editor.org/rfc/rfc9126#section-3)
//   - FAPI 2.0 Message Signing §5.3.1 (https://openid.net/specs/fapi-message-signing-2_0.html#section-5.3.1)
//   - See: https://github.com/panyam/oneauth/issues/338

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/panyam/oneauth/apiauth"
	"github.com/panyam/oneauth/core"
	"github.com/panyam/oneauth/keys"
	"github.com/panyam/oneauth/utils"
)

const jarIssuer = "https://as.example.com"

type jarFixture struct {
	*parFixture
	keyStore keys.KeyStorage
	key      *ecdsa.PrivateKey
	apps     *core.InMemoryAppStore
	verif    *apiauth.RequestObjectVerifier
}

// newJARFixture is the PAR fixture with request objects on. par-client
// has an ES256 key, as DCR stores an inline jwks.
func newJARFixture(t *testing.T, fapi2 bool) *jarFixture {
	t.Helper()
	ctx := context.Background()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	pubPEM, err := utils.EncodePublicKeyPEM(&key.PublicKey)
	require.NoError(t, err)
	ks := keys.NewInMemoryKeyStore()
	_, err = ks.PutKey(ctx, &keys.PutKeyRequest{Record: &keys.KeyRecord{ClientID: parClientID, Key: pubPEM, Algorithm: "ES256"}})
	require.NoError(t, err)
	apps := core.NewInMemoryAppStore()
	_, err = apps.SaveApp(ctx, &core.SaveAppRequest{App: &core.AppRegistration{ClientID: parClientID}})
	require.NoError(t, err)

	verif := apiauth.NewRequestObjectVerifier(ks, apps, nil)
	verif.Issuer = jarIssuer
	verif.FAPI2 = fapi2
	verif.SigningAlgs = []string{"PS256", "ES256"}
	f := newPARFixture(t)
	f.authz.RequestObjects = verif
	return &jarFixture{parFixture: f, keyStore: ks, key: key, apps: apps, verif: verif}
}

// requestClaims is a valid request object's claims for parForm's request.
func requestClaims() jwt.MapClaims {
	now := time.Now()
	claims := jwt.MapClaims{"iss": parClientID, "aud": jarIssuer, "nbf": now.Unix(), "exp": now.Add(5 * time.Minute).Unix()}
	for k, v := range parForm(nil) {
		claims[k] = v[0]
	}
	return claims
}

func (f *jarFixture) sign(t *testing.T, claims jwt.MapClaims) string {
	t.Helper()
	tok, err := jwt.NewWithClaims(jwt.SigningMethodES256, claims).SignedString(f.key)
	require.NoError(t, err)
	return tok
}

func jarForm(requestObject string) url.Values {
	return url.Values{"client_id": {parClientID}, "request": {requestObject}}
}

func pushError(t *testing.T, rr *httptest.ResponseRecorder) string {
	t.Helper()
	require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
	var body map[string]any
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
	return body["error"].(string)
}

// RFC 9126 §3: with a request object, the AS uses only its parameters. A
// scope sent beside it is ignored.
func TestJAR_PARUsesOnlyTheRequestObjectsParameters(t *testing.T) {
	f := newJARFixture(t, false)
	claims := requestClaims()
	claims["state"] = "from-the-object"
	form := jarForm(f.sign(t, claims))
	form.Set("scope", "admin")

	requestURI := f.pushOK(t, form, "")
	req, errCode, desc := f.authorize(t, requestURI, parClientID)
	require.Empty(t, errCode, desc)
	assert.Equal(t, "read", req.Scope)
	assert.Equal(t, "from-the-object", req.State)
	assert.Equal(t, parRedirectURI, req.RedirectURI)
}

// RFC 9101 §5, §6: each of these is refused with invalid_request_object.
func TestJAR_PARRefusesBadRequestObjects(t *testing.T) {
	f := newJARFixture(t, false)
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	with := func(change func(jwt.MapClaims)) jwt.MapClaims {
		c := requestClaims()
		change(c)
		return c
	}
	signed := func(claims jwt.MapClaims, method jwt.SigningMethod, key any) string {
		tok, err := jwt.NewWithClaims(method, claims).SignedString(key)
		require.NoError(t, err)
		return tok
	}
	cases := map[string]string{
		"another key's signature": signed(requestClaims(), jwt.SigningMethodES256, other),
		"alg none":                signed(requestClaims(), jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType),
		"HMAC":                    signed(requestClaims(), jwt.SigningMethodHS256, []byte("a-shared-secret-of-thirty-two-by")),
		"another client_id":       f.sign(t, with(func(c jwt.MapClaims) { c["client_id"] = "someone-else" })),
		"no client_id":            f.sign(t, with(func(c jwt.MapClaims) { delete(c, "client_id") })),
		"iss not the client":      f.sign(t, with(func(c jwt.MapClaims) { c["iss"] = "someone-else" })),
		"aud another server":      f.sign(t, with(func(c jwt.MapClaims) { c["aud"] = "https://other.example" })),
		"expired":                 f.sign(t, with(func(c jwt.MapClaims) { c["exp"] = time.Now().Add(-time.Minute).Unix() })),
		"nested request_uri":      f.sign(t, with(func(c jwt.MapClaims) { c["request_uri"] = "urn:x" })),
		"not a JWT":               "not-a-jwt",
	}
	for name, obj := range cases {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, "invalid_request_object", pushError(t, f.push(t, jarForm(obj), "")))
		})
	}
}

// FAPI 2.0 Message Signing §5.3.1: aud, exp and nbf are required, exp is
// at most 60 minutes after nbf, and nbf at most 60 minutes in the past.
// nbf a few seconds ahead passes, within the 10-second clock skew.
func TestJAR_FAPI2LifetimeRules(t *testing.T) {
	f := newJARFixture(t, true)
	now := time.Now()
	refused := map[string]func(jwt.MapClaims){
		"no exp":          func(c jwt.MapClaims) { delete(c, "exp") },
		"no nbf":          func(c jwt.MapClaims) { delete(c, "nbf") },
		"no aud":          func(c jwt.MapClaims) { delete(c, "aud") },
		"exp over 60 min": func(c jwt.MapClaims) { c["exp"] = now.Add(61 * time.Minute).Unix() },
		"nbf over 60 min": func(c jwt.MapClaims) {
			c["nbf"] = now.Add(-61 * time.Minute).Unix()
			c["exp"] = now.Add(-2 * time.Minute).Add(time.Hour).Unix()
		},
	}
	for name, change := range refused {
		t.Run(name, func(t *testing.T) {
			c := requestClaims()
			change(c)
			assert.Equal(t, "invalid_request_object", pushError(t, f.push(t, jarForm(f.sign(t, c)), "")))
		})
	}

	c := requestClaims()
	c["nbf"] = now.Add(8 * time.Second).Unix()
	f.pushOK(t, jarForm(f.sign(t, c)), "")

	// Without FAPI2 the same object without exp or nbf is accepted.
	plain := newJARFixture(t, false)
	c = requestClaims()
	delete(c, "exp")
	delete(c, "nbf")
	plain.pushOK(t, jarForm(plain.sign(t, c)), "")
}

// RFC 9101 §10.5: a client registered with require_signed_request_object,
// or a server that requires request objects, refuses a plain push.
func TestJAR_RequireSignedRequestObjectRefusesPlainRequests(t *testing.T) {
	f := newJARFixture(t, false)
	f.pushOK(t, parForm(nil), "")

	_, err := f.apps.SaveApp(context.Background(), &core.SaveAppRequest{App: &core.AppRegistration{ClientID: parClientID, RequireSignedRequestObject: true}})
	require.NoError(t, err)
	assert.Equal(t, "invalid_request", pushError(t, f.push(t, parForm(nil), "")))
	f.pushOK(t, jarForm(f.sign(t, requestClaims())), "")

	g := newJARFixture(t, false)
	g.verif.RequireSignedRequestObject = true
	assert.Equal(t, "invalid_request", pushError(t, g.push(t, parForm(nil), "")))
	g.pushOK(t, jarForm(g.sign(t, requestClaims())), "")
}

// Without request objects on, `request` is refused as before.
func TestJAR_OffRefusesRequestObjects(t *testing.T) {
	f := newJARFixture(t, false)
	obj := f.sign(t, requestClaims())
	f.authz.RequestObjects = nil
	assert.Equal(t, "request_not_supported", pushError(t, f.push(t, jarForm(obj), "")))
}

// RFC 9101 §6.3: /authorize verifies a request object sent there too. A
// bad one goes back to the outer redirect_uri when it is registered.
func TestJAR_AuthorizeVerifiesRequestObjects(t *testing.T) {
	f := newJARFixture(t, false)
	get := func(q url.Values) (*apiauth.AuthorizationRequest, bool, string) {
		req, display, code, _ := f.authz.ParseAndValidate(httptest.NewRequest(http.MethodGet, "/authorize?"+q.Encode(), nil))
		return req, display, code
	}

	req, _, code := get(jarForm(f.sign(t, requestClaims())))
	require.Empty(t, code)
	assert.Equal(t, "read", req.Scope)
	assert.Equal(t, parRedirectURI, req.RedirectURI)

	bad := requestClaims()
	bad["client_id"] = "someone-else"
	q := jarForm(f.sign(t, bad))
	q.Set("redirect_uri", parRedirectURI)
	q.Set("state", "outer")
	req, display, code := get(q)
	assert.Equal(t, "invalid_request_object", code)
	assert.False(t, display, "a registered outer redirect_uri gets the error")
	assert.Equal(t, "outer", req.State)
}

// Object and array claims become the JSON the parameter form carries, and
// numbers their decimal form.
func TestJAR_StructuredClaimsBecomeParameters(t *testing.T) {
	f := newJARFixture(t, false)
	c := requestClaims()
	c["scope"] = "openid read"
	c["nonce"] = "n-1"
	c["max_age"] = 300
	c["claims"] = map[string]any{"id_token": map[string]any{"email": nil}}
	requestURI := f.pushOK(t, jarForm(f.sign(t, c)), "")

	resp, err := f.store.GetPushedAuthorizationRequest(context.Background(), &core.GetPushedAuthorizationRequestRequest{RequestURI: requestURI})
	require.NoError(t, err)
	payload := resp.Request.Payload
	assert.Equal(t, "300", payload.Get("max_age"))
	assert.JSONEq(t, `{"id_token":{"email":null}}`, payload.Get("claims"))
	assert.Empty(t, payload.Get("request"), "the object itself isn't stored")
	assert.Empty(t, payload.Get("exp"), "JWT claims aren't parameters")
}

// NewOneAuth picks FAPI 2.0's algorithms under FAPI2 and refuses HMAC.
func TestJAR_OneAuthConfig(t *testing.T) {
	base := func(fapi2 bool, jar *apiauth.JARConfig) apiauth.OneAuthConfig {
		cfg := apiauth.OneAuthConfig{
			KeyStore: keys.NewInMemoryKeyStore(), AppStore: core.NewInMemoryAppStore(), Issuer: jarIssuer,
			SigningKey: []byte("jar-as-signing-key-of-32-bytes-x"), SigningAlg: "HS256", JAR: jar, FAPI2: fapi2,
		}
		if fapi2 {
			cfg.DPoP = apiauth.NewDPoPProofValidator(apiauth.DPoPConfig{EndpointURL: testProofURL})
		}
		return cfg
	}
	assert.Nil(t, apiauth.NewOneAuth(base(false, nil)).RequestObjectSigningAlgs())
	assert.Equal(t, apiauth.DefaultRequestObjectSigningAlgs, apiauth.NewOneAuth(base(false, &apiauth.JARConfig{})).RequestObjectSigningAlgs())
	assert.Equal(t, []string{"PS256", "ES256", "EdDSA"}, apiauth.NewOneAuth(base(true, &apiauth.JARConfig{})).RequestObjectSigningAlgs())
	assert.Panics(t, func() { apiauth.NewOneAuth(base(false, &apiauth.JARConfig{SigningAlgs: []string{"HS256"}})) })
}

// RFC 9126 §2.1 and RFC 7521 §4.2: a client authenticating with
// private_key_jwt may leave client_id out of the push, since the assertion
// names it. A FAPI 2.0 Message Signing client does exactly that, with the
// request object as the only other parameter.
func TestJAR_PARTakesTheClientFromTheAssertion(t *testing.T) {
	f := newJARFixture(t, true)
	_, err := f.apps.SaveApp(context.Background(), &core.SaveAppRequest{App: &core.AppRegistration{ClientID: parClientID, TokenEndpointAuthMethod: "private_key_jwt"}})
	require.NoError(t, err)
	f.handler.AppStore = f.apps
	f.handler.Authenticator = apiauth.NewClientAuthenticatorWithOptions(f.keyStore, apiauth.ClientAuthenticatorOptions{AppStore: f.apps})
	f.handler.AcceptedAudiences = []string{jarIssuer}

	assertion := func() string {
		now := time.Now()
		tok, err := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
			"iss": parClientID, "sub": parClientID, "aud": jarIssuer, "jti": now.Format(time.RFC3339Nano),
			"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(),
		}).SignedString(f.key)
		require.NoError(t, err)
		return tok
	}
	form := url.Values{
		"request":               {f.sign(t, requestClaims())},
		"client_assertion_type": {apiauth.ClientAssertionTypeJWTBearer},
		"client_assertion":      {assertion()},
	}
	requestURI := f.pushOK(t, form, "")
	req, errCode, desc := f.authorize(t, requestURI, parClientID)
	require.Empty(t, errCode, desc)
	assert.Equal(t, parClientID, req.ClientID)

	form.Set("client_assertion", "not-a-jwt")
	rr := f.push(t, form, "")
	assert.Equal(t, http.StatusUnauthorized, rr.Code, rr.Body.String())
}
