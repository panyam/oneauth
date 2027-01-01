package admin

import (
	"crypto/ecdsa"
	"crypto/rsa"
	"fmt"
	"log"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/panyam/oneauth/core"
	"github.com/panyam/oneauth/utils"
)

// mintStandardClaims are the JWT claim keys MintResourceToken owns. Custom
// claims passed in via the customClaims map cannot overwrite these — collisions
// are logged and ignored.
var mintStandardClaims = map[string]bool{
	"sub": true, "iss": true, "aud": true, "exp": true,
	"iat": true, "type": true, "scopes": true, "jti": true,
	"client_id":             true,
	"authorization_details": true, // RFC 9396
}

// MintResourceToken creates a resource-scoped JWT for a user on behalf of a
// registered App, signed with the app's own signing key (federated token
// pattern — the resource server verifies with the same key, no AS callback
// needed). The signing algorithm is auto-detected from the key's Go type:
//
//   - []byte → HS256
//   - *rsa.PrivateKey → RS256
//   - *ecdsa.PrivateKey → ES256
//
// customClaims is merged into the JWT alongside the standard claims (sub,
// client_id, type, scopes, iat, exp). Keys colliding with standard claims
// are logged and dropped — standard claims are owned by the minter. The token
// lasts DefaultMintTTL unless WithTTL says otherwise.
//
// The token has no iss or aud unless opts set them. A resource server that
// checks either one (APIMiddleware with JWTIssuer or JWTAudience, mcpkit's
// JWTValidator) rejects a token without them. Pass WithIssuer and
// WithAudience when minting for such a server.
func MintResourceToken(userID, appClientID string, signingKey any, customClaims map[string]any, scopes []string, authzDetails []core.AuthorizationDetail, opts ...MintOption) (string, error) {
	method, err := signingMethodFromKey(signingKey)
	if err != nil {
		return "", err
	}

	now := time.Now()
	claims := jwt.MapClaims{
		"sub":       userID,
		"client_id": appClientID,
		"type":      "access",
		"scopes":    scopes,
		"iat":       now.Unix(),
	}

	if len(authzDetails) > 0 {
		claims["authorization_details"] = authzDetails
	}

	var o mintOptions
	for _, opt := range opts {
		opt(&o)
	}
	ttl := o.ttl
	if ttl <= 0 {
		ttl = DefaultMintTTL
	}
	claims["exp"] = now.Add(ttl).Unix()
	if o.issuer != "" {
		claims["iss"] = o.issuer
	}
	switch len(o.audience) {
	case 0:
	case 1:
		claims["aud"] = o.audience[0]
	default:
		claims["aud"] = o.audience
	}

	for k, v := range customClaims {
		if mintStandardClaims[k] {
			log.Printf("MintResourceToken: customClaims attempted to override standard claim %q (ignored)", k)
			continue
		}
		claims[k] = v
	}

	token := jwt.NewWithClaims(method, claims)
	if kid, err := utils.ComputeKid(signingKey, method.Alg()); err == nil {
		token.Header["kid"] = kid
	}
	return token.SignedString(signingKey)
}

// MintOption sets a standard claim on a token from MintResourceToken. The
// customClaims map can't set standard claims, so an option is the only way to
// set iss or aud.
type MintOption func(*mintOptions)

type mintOptions struct {
	issuer   string
	audience []string
	ttl      time.Duration
}

// DefaultMintTTL is how long a token from MintResourceToken lasts without
// WithTTL.
const DefaultMintTTL = 15 * time.Minute

// WithTTL sets how long the token lasts, in place of DefaultMintTTL. A
// resource server can't take a minted token back, so a stolen one works until
// it expires, and a shorter life limits that. Zero or a negative duration
// keeps the default. exp is in whole seconds.
func WithTTL(ttl time.Duration) MintOption {
	return func(o *mintOptions) { o.ttl = ttl }
}

// WithIssuer sets the token's iss claim. An empty issuer leaves iss out, as
// if the option weren't passed. The last WithIssuer wins.
func WithIssuer(issuer string) MintOption {
	return func(o *mintOptions) { o.issuer = issuer }
}

// WithAudience sets the token's aud claim. One audience comes out as a JSON
// string and several as an array, since RFC 7519 §4.1.3 allows both. Empty
// strings are dropped, and no audiences leaves aud out. The last WithAudience
// wins.
func WithAudience(audiences ...string) MintOption {
	return func(o *mintOptions) {
		o.audience = nil
		for _, a := range audiences {
			if a != "" {
				o.audience = append(o.audience, a)
			}
		}
	}
}

// signingMethodFromKey returns the appropriate jwt.SigningMethod for the given key type.
func signingMethodFromKey(key any) (jwt.SigningMethod, error) {
	switch key.(type) {
	case []byte:
		return jwt.SigningMethodHS256, nil
	case *rsa.PrivateKey:
		return jwt.SigningMethodRS256, nil
	case *ecdsa.PrivateKey:
		return jwt.SigningMethodES256, nil
	default:
		return nil, fmt.Errorf("unsupported signing key type: %T", key)
	}
}
