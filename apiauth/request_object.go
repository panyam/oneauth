package apiauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/panyam/oneauth/core"
	"github.com/panyam/oneauth/keys"
)

// JARConfig turns on JWT-secured authorization requests (RFC 9101): a
// client may send its authorization request as a signed JWT in the
// `request` parameter, at PAR or at /authorize, and the server takes the
// request's parameters from the verified JWT alone.
//
// See: https://www.rfc-editor.org/rfc/rfc9101
type JARConfig struct {
	// RequireSignedRequestObject refuses every authorization request that
	// doesn't come as a request object, the server-wide form of the
	// require_signed_request_object client metadata (RFC 9101 §10.5).
	RequireSignedRequestObject bool

	// SigningAlgs are the algorithms a request object may be signed with.
	// Empty means DefaultRequestObjectSigningAlgs, or PS256, ES256 and
	// EdDSA under FAPI2. HMAC and `none` are never accepted.
	SigningAlgs []string
}

// DefaultRequestObjectSigningAlgs are the request object algorithms a
// server accepts when JARConfig.SigningAlgs is empty and FAPI2 is off.
var DefaultRequestObjectSigningAlgs = []string{"RS256", "PS256", "ES256", "EdDSA"}

// fapi2RequestObjectMaxLifetime bounds a FAPI 2.0 request object: exp at
// most 60 minutes after nbf, and nbf at most 60 minutes in the past.
//
// See: https://openid.net/specs/fapi-message-signing-2_0.html#section-5.3.1
const fapi2RequestObjectMaxLifetime = 60 * time.Minute

// errInvalidRequestObject marks a request object the server refuses. It
// maps to the invalid_request_object error code (RFC 9101 §6.3).
var errInvalidRequestObject = errors.New("invalid request object")

// RequestObjectVerifier verifies RFC 9101 request objects against the
// client's registered keys: the KeyStore entry DCR stored, or its
// jwks_uri, the same keys its private_key_jwt assertions use.
type RequestObjectVerifier struct {
	// Issuer is the AS's issuer identifier. A request object's aud must
	// contain it.
	Issuer string

	// SigningAlgs are the algorithms accepted. Required.
	SigningAlgs []string

	// RequireSignedRequestObject is JARConfig.RequireSignedRequestObject.
	RequireSignedRequestObject bool

	// FAPI2 adds the FAPI 2.0 Message Signing rules: aud, exp and nbf are
	// required, and exp - nbf and now - nbf are at most 60 minutes.
	FAPI2 bool

	// AppStore finds a client's registration: its jwks_uri,
	// request_object_signing_alg and require_signed_request_object.
	AppStore core.AppRegistrationStore

	keys *clientAuthenticator
}

// NewRequestObjectVerifier returns a verifier that finds each client's
// key in kl, or at the jwks_uri its registration in appStore names,
// fetched with fetcher (nil uses a default ClientJWKSFetcher).
func NewRequestObjectVerifier(kl keys.KeyLookup, appStore core.AppRegistrationStore, fetcher *ClientJWKSFetcher) *RequestObjectVerifier {
	a := newClientAuthenticator(kl, appStore, nil).(*clientAuthenticator)
	if fetcher != nil {
		a.jwks = fetcher
	}
	return &RequestObjectVerifier{AppStore: appStore, keys: a}
}

// requestObjectSigningAlg is the algorithm app registered for its request
// objects, for clientVerifyKey.
func requestObjectSigningAlg(app *core.AppRegistration) string {
	return app.RequestObjectSigningAlg
}

// jwtOnlyClaims are request object claims that describe the JWT itself
// rather than the authorization request, so they don't become parameters.
var jwtOnlyClaims = []string{"iss", "aud", "exp", "nbf", "iat", "jti", "sub"}

// Verify checks a request object clientID sent and returns the
// authorization request it carries, as parameters. Every refusal wraps
// errInvalidRequestObject, apart from a failure to look up the client,
// which is returned as it is.
//
// The checks are RFC 9101's: a signature by the client's registered key
// with an accepted algorithm (§6.1), client_id equal to clientID and iss
// equal to it when present (§5), no nested request or request_uri (§4),
// and aud containing the issuer when present (§6.1). Under FAPI2, aud,
// exp and nbf are required, with the lifetime limits above.
func (v *RequestObjectVerifier) Verify(ctx context.Context, clientID, requestObject string, now time.Time) (url.Values, error) {
	unverified, _, err := jwt.NewParser(jwt.WithoutClaimsValidation()).ParseUnverified(requestObject, jwt.MapClaims{})
	if err != nil {
		return nil, fmt.Errorf("%w: malformed request object: %v", errInvalidRequestObject, err)
	}
	headerAlg, _ := unverified.Header["alg"].(string)
	if !slices.Contains(v.SigningAlgs, headerAlg) {
		return nil, fmt.Errorf("%w: request object algorithm %q is not accepted", errInvalidRequestObject, headerAlg)
	}
	key, alg, err := v.keys.clientVerifyKey(ctx, clientID, unverified.Header, requestObjectSigningAlg)
	if errors.Is(err, ErrClientMetadataUnavailable) {
		return nil, err
	}
	if err != nil {
		return nil, fmt.Errorf("%w: no key to verify the request object: %v", errInvalidRequestObject, err)
	}
	parser := jwt.NewParser(jwt.WithValidMethods([]string{alg}), jwt.WithLeeway(ClientAssertionClockSkew), jwt.WithTimeFunc(func() time.Time { return now }))
	verified, err := parser.Parse(requestObject, func(*jwt.Token) (any, error) { return key, nil })
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errInvalidRequestObject, err)
	}
	claims := verified.Claims.(jwt.MapClaims)
	if err := v.checkClaims(claims, clientID, now); err != nil {
		return nil, err
	}
	return requestObjectParams(claims)
}

func (v *RequestObjectVerifier) checkClaims(claims jwt.MapClaims, clientID string, now time.Time) error {
	if cid, _ := claims["client_id"].(string); cid != clientID {
		return fmt.Errorf("%w: client_id in the request object must equal the client_id parameter (RFC 9101 §5)", errInvalidRequestObject)
	}
	if iss, ok := claims["iss"]; ok && iss != clientID {
		return fmt.Errorf("%w: iss must be the client_id", errInvalidRequestObject)
	}
	if _, ok := claims["request"]; ok {
		return fmt.Errorf("%w: a request object must not contain request (RFC 9101 §4)", errInvalidRequestObject)
	}
	if _, ok := claims["request_uri"]; ok {
		return fmt.Errorf("%w: a request object must not contain request_uri (RFC 9101 §4)", errInvalidRequestObject)
	}
	if _, ok := claims["aud"]; ok || v.FAPI2 {
		if !matchesAudience(claims, v.Issuer) {
			return fmt.Errorf("%w: aud must contain the issuer %s", errInvalidRequestObject, v.Issuer)
		}
	}
	if !v.FAPI2 {
		return nil
	}
	exp, err := claims.GetExpirationTime()
	if err != nil || exp == nil {
		return fmt.Errorf("%w: exp is required", errInvalidRequestObject)
	}
	nbf, err := claims.GetNotBefore()
	if err != nil || nbf == nil {
		return fmt.Errorf("%w: nbf is required", errInvalidRequestObject)
	}
	if exp.Sub(nbf.Time) > fapi2RequestObjectMaxLifetime {
		return fmt.Errorf("%w: exp must be at most 60 minutes after nbf", errInvalidRequestObject)
	}
	if now.Sub(nbf.Time) > fapi2RequestObjectMaxLifetime {
		return fmt.Errorf("%w: nbf must be at most 60 minutes in the past", errInvalidRequestObject)
	}
	return nil
}

// requestObjectParams turns a request object's claims into authorization
// request parameters. A string stays as it is, a number is written in
// decimal, and an object or array (claims, authorization_details) is
// written as the JSON the query-parameter form would carry.
func requestObjectParams(claims jwt.MapClaims) (url.Values, error) {
	params := url.Values{}
	for name, value := range claims {
		if slices.Contains(jwtOnlyClaims, name) {
			continue
		}
		switch v := value.(type) {
		case string:
			params.Set(name, v)
		case float64:
			params.Set(name, strconv.FormatFloat(v, 'f', -1, 64))
		case json.Number:
			params.Set(name, v.String())
		case bool:
			params.Set(name, strconv.FormatBool(v))
		case nil:
		default:
			raw, err := json.Marshal(v)
			if err != nil {
				return nil, fmt.Errorf("%w: claim %s: %v", errInvalidRequestObject, name, err)
			}
			params.Set(name, string(raw))
		}
	}
	return params, nil
}

// requiresSignedRequest reports whether clientID's authorization requests
// must come as request objects: because the server requires them, or
// because the client registered require_signed_request_object.
func (v *RequestObjectVerifier) requiresSignedRequest(ctx context.Context, clientID string) (bool, *GrantError) {
	if v.RequireSignedRequestObject {
		return true, nil
	}
	reg, gErr := clientRegistration(ctx, v.AppStore, strings.TrimSpace(clientID))
	if gErr != nil {
		return false, gErr
	}
	return reg != nil && reg.RequireSignedRequestObject, nil
}
