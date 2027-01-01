package core

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"time"
)

// Default token expiry durations for OAuth tokens.
const (
	TokenExpiryAccessToken  = 15 * time.Minute   // 15 minutes
	TokenExpiryRefreshToken = 7 * 24 * time.Hour // 7 days
)

// Common errors for token operations.
var (
	ErrTokenNotFound  = fmt.Errorf("token not found")
	ErrTokenExpired   = fmt.Errorf("token expired")
	ErrTokenRevoked   = fmt.Errorf("token revoked")
	ErrTokenReused    = fmt.Errorf("token reuse detected")
	ErrInvalidGrant   = fmt.Errorf("invalid grant")
	ErrInvalidScope   = fmt.Errorf("invalid scope")
	ErrAPIKeyNotFound = fmt.Errorf("api key not found")
)

// GenerateSecureToken generates a cryptographically secure random token.
func GenerateSecureToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("failed to generate token: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// RefreshToken represents a long-lived refresh token for API access.
type RefreshToken struct {
	Token                string                `json:"token"`                           // 64-char hex token value
	TokenHash            string                `json:"token_hash"`                      // SHA256 hash for storage (optional)
	Subject              string                `json:"subject"`                         // Principal the token represents (RFC 7519 sub) — user ID for user-bound tokens, client_id for client_credentials
	ClientID             string                `json:"client_id"`                       // Optional client/app identifier
	DeviceInfo           map[string]any        `json:"device_info"`                     // User agent, IP, etc.
	Family               string                `json:"family"`                          // Token family for rotation tracking
	Generation           int                   `json:"generation"`                      // Increments on rotation
	Scopes               []string              `json:"scopes"`                          // Granted scopes
	AuthorizationDetails []AuthorizationDetail `json:"authorization_details,omitempty"` // RFC 9396
	Confirmation         *Confirmation         `json:"confirmation,omitempty"`          // RFC 9449 §5 sender-constraint; nil = plain bearer
	CreatedAt            time.Time             `json:"created_at"`
	ExpiresAt            time.Time             `json:"expires_at"`
	LastUsedAt           time.Time             `json:"last_used_at"`
	RevokedAt            *time.Time            `json:"revoked_at,omitempty"`
	Revoked              bool                  `json:"revoked"`

	// AccessTokens are the unexpired access tokens issued with this
	// refresh token (RefreshTokenStore.RecordAccessToken), kept so
	// revoking the family can blacklist them.
	AccessTokens []IssuedAccessToken `json:"access_tokens,omitempty"`

	// OIDC is what an ID token minted on refresh repeats from the login
	// that started the grant (OIDC Core §12.2). Rotation carries it
	// forward. Nil for a grant without the "openid" scope.
	OIDC *OIDCGrant `json:"oidc,omitempty"`

	// Resources are the RFC 8707 resource indicators the grant was
	// authorized for. A refresh binds the new access token's aud to them,
	// or to the subset the refresh request names (RFC 8707 §2.2).
	// Rotation carries them forward. Empty for a grant without resources.
	Resources []string `json:"resources,omitempty"`
}

// OIDCGrant is the part of an OpenID Connect authorization a refresh
// token keeps. A refresh issues a new ID token, which must report the
// original login's auth_time, acr and amr rather than the refresh time
// (OIDC Core §12.2). The §5.5 claims request applies to the whole grant,
// so the refreshed ID token and access token ask for the same claims.
type OIDCGrant struct {
	// AuthTime is the `auth_time` of the login. Zero leaves it out.
	AuthTime time.Time `json:"auth_time,omitempty"`

	// ACR and AMR are the `acr` and `amr` of the login (OIDC Core §2).
	// Empty leaves them out.
	ACR string   `json:"acr,omitempty"`
	AMR []string `json:"amr,omitempty"`

	// IDTokenClaims and UserinfoClaims are the claim names the §5.5
	// claims request asked for in the ID token and at userinfo.
	IDTokenClaims  []string `json:"id_token_claims,omitempty"`
	UserinfoClaims []string `json:"userinfo_claims,omitempty"`
}

// IssuedAccessToken identifies an access token by its `jti` and `exp`,
// which is what a TokenBlacklist entry needs.
type IssuedAccessToken struct {
	TokenID   string    `json:"token_id"`
	ExpiresAt time.Time `json:"expires_at"`
}

// AppendIssuedAccessToken returns list plus tok, without the entries
// that expired before now. Store backends share it so they prune alike.
func AppendIssuedAccessToken(list []IssuedAccessToken, tok IssuedAccessToken, now time.Time) []IssuedAccessToken {
	out := LiveIssuedAccessTokens(list, now)
	return append(out, tok)
}

// LiveIssuedAccessTokens returns the entries of list that expire after now.
func LiveIssuedAccessTokens(list []IssuedAccessToken, now time.Time) []IssuedAccessToken {
	var out []IssuedAccessToken
	for _, t := range list {
		if t.ExpiresAt.After(now) {
			out = append(out, t)
		}
	}
	return out
}

// IsExpired checks if a refresh token has expired.
func (t *RefreshToken) IsExpired() bool {
	return time.Now().After(t.ExpiresAt)
}

// IsValid checks if a refresh token is valid (not expired and not revoked).
func (t *RefreshToken) IsValid() bool {
	return !t.Revoked && !t.IsExpired()
}

// APIKey represents a long-lived API key for programmatic access.
type APIKey struct {
	KeyID      string     `json:"key_id"`   // Public identifier (e.g., "oa_abc123...")
	KeyHash    string     `json:"key_hash"` // bcrypt hash of the secret portion
	Subject    string     `json:"subject"`  // Principal the key represents (RFC 7519 sub) — user ID for user-bound keys, client_id for service accounts
	Name       string     `json:"name"`     // User-defined label
	Scopes     []string   `json:"scopes"`   // Allowed scopes
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"` // Optional expiry
	LastUsedAt time.Time  `json:"last_used_at"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
	Revoked    bool       `json:"revoked"`
}

// IsExpired checks if an API key has expired.
func (k *APIKey) IsExpired() bool {
	if k.ExpiresAt == nil {
		return false // No expiry set
	}
	return time.Now().After(*k.ExpiresAt)
}

// IsValid checks if an API key is valid (not expired and not revoked).
func (k *APIKey) IsValid() bool {
	return !k.Revoked && !k.IsExpired()
}

// TokenPair represents the response from a successful authentication.
type TokenPair struct {
	AccessToken          string                `json:"access_token"`
	TokenType            string                `json:"token_type"` // "Bearer", or "DPoP" when the token is sender-constrained (RFC 9449 §5)
	ExpiresIn            int64                 `json:"expires_in"` // Seconds until access token expires
	RefreshToken         string                `json:"refresh_token,omitempty"`
	Scope                string                `json:"scope,omitempty"`
	AuthorizationDetails []AuthorizationDetail `json:"authorization_details,omitempty"` // RFC 9396

	// IDToken is the OIDC Core §3.1.3.3 ID token, issued alongside the
	// access token when the grant's scope includes "openid" and the AS has
	// OIDC turned on. Empty otherwise.
	IDToken string `json:"id_token,omitempty"`

	// IssuedTokenType identifies the type of token issued (RFC 8693 §2.2,
	// REQUIRED for token-exchange responses; absent for other grants).
	// Common values:
	//   urn:ietf:params:oauth:token-type:access_token
	//   urn:ietf:params:oauth:token-type:refresh_token
	//   urn:ietf:params:oauth:token-type:jwt
	IssuedTokenType string `json:"issued_token_type,omitempty"`
}

// TokenRequest represents a request to the token endpoint.
type TokenRequest struct {
	GrantType            string                `json:"grant_type"`                      // "password", "refresh_token", "client_credentials", "urn:ietf:params:oauth:grant-type:jwt-bearer", "urn:ietf:params:oauth:grant-type:token-exchange"
	Username             string                `json:"username,omitempty"`              // For password grant
	Password             string                `json:"password,omitempty"`              // For password grant
	RefreshToken         string                `json:"refresh_token,omitempty"`         // For refresh_token grant
	Scope                string                `json:"scope,omitempty"`                 // Requested scopes
	ClientID             string                `json:"client_id,omitempty"`             // Client identifier (for client_credentials, optional for others)
	ClientSecret         string                `json:"client_secret,omitempty"`         // Client secret (for client_credentials via client_secret_post)
	AuthorizationDetails []AuthorizationDetail `json:"authorization_details,omitempty"` // RFC 9396

	// Assertion is the signed JWT for grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer
	// (RFC 7523 §2.1). The AS validates the assertion against a configured
	// trusted-issuer registry and issues an access token in exchange.
	Assertion string `json:"assertion,omitempty"`

	// DeviceCode is the high-entropy identifier returned by
	// /device/authorize (RFC 8628 §3.2) that the device polls with at
	// grant_type=urn:ietf:params:oauth:grant-type:device_code.
	DeviceCode string `json:"device_code,omitempty"`

	// Code is the high-entropy authorization code returned to the
	// client via the /authorize redirect (RFC 6749 §4.1.2). Sent on
	// grant_type=authorization_code along with CodeVerifier and
	// RedirectURI.
	Code string `json:"code,omitempty"`

	// CodeVerifier is the PKCE verifier (RFC 7636 §4.1) the client
	// committed to via code_challenge at /authorize time. Required on
	// grant_type=authorization_code when the original authorization
	// request included a code_challenge.
	CodeVerifier string `json:"code_verifier,omitempty"`

	// RedirectURI is the verbatim redirect_uri the client used at the
	// /authorize step. RFC 6749 §4.1.3 requires it on the
	// authorization_code redemption so the AS can re-check binding.
	RedirectURI string `json:"redirect_uri,omitempty"`

	// ClientAssertionType + ClientAssertion authenticate the *client*
	// itself — distinct from Assertion (which authenticates the
	// resource owner via the jwt-bearer grant). Per RFC 7521 §4.2 +
	// RFC 7523 §2.2 + OIDC Core §9, ClientAssertionType MUST be
	// "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" and
	// ClientAssertion is a signed JWT with iss == sub == client_id.
	// Used by the private_key_jwt and client_secret_jwt token-endpoint
	// authentication methods.
	ClientAssertionType string `json:"client_assertion_type,omitempty"`
	ClientAssertion     string `json:"client_assertion,omitempty"`

	// SubjectToken / SubjectTokenType / RequestedTokenType / Resource / Audience
	// support grant_type=urn:ietf:params:oauth:grant-type:token-exchange (RFC 8693).
	// SubjectToken is the credential representing the party on whose behalf
	// the request is made; SubjectTokenType identifies its kind (e.g.,
	// urn:ietf:params:oauth:token-type:jwt). RequestedTokenType (optional)
	// identifies the desired output token kind; defaults to access_token.
	SubjectToken       string `json:"subject_token,omitempty"`
	SubjectTokenType   string `json:"subject_token_type,omitempty"`
	ActorToken         string `json:"actor_token,omitempty"`
	ActorTokenType     string `json:"actor_token_type,omitempty"`
	RequestedTokenType string `json:"requested_token_type,omitempty"`
	Resource           string `json:"resource,omitempty"`
	Audience           string `json:"audience,omitempty"`

	// Resources are the RFC 8707 resource indicators, every `resource`
	// parameter of a form-encoded request in order. Resource is the first
	// of them, and a JSON request sets only Resource.
	Resources []string `json:"resources,omitempty"`

	// Audiences holds every RFC 8693 §2.1 audience the request named, since
	// the parameter may repeat. Audience holds the first.
	Audiences []string `json:"audiences,omitempty"`
}

// ResourceIndicators returns the request's RFC 8707 resource indicators:
// Resources, or Resource alone when only that is set.
func (r *TokenRequest) ResourceIndicators() []string {
	if len(r.Resources) > 0 {
		return r.Resources
	}
	if r.Resource != "" {
		return []string{r.Resource}
	}
	return nil
}

// AudienceNames returns the request's RFC 8693 audiences: Audiences, or
// Audience alone when only that is set.
func (r *TokenRequest) AudienceNames() []string {
	if len(r.Audiences) > 0 {
		return r.Audiences
	}
	if r.Audience != "" {
		return []string{r.Audience}
	}
	return nil
}

// TokenError represents an OAuth 2.0 compliant error response.
type TokenError struct {
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description,omitempty"`
}

// GenerateAPIKeyID generates a new API key ID with prefix.
func GenerateAPIKeyID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("failed to generate key ID: %w", err)
	}
	return "oa_" + hex.EncodeToString(b), nil
}

// GenerateAPIKeySecret generates the secret portion of an API key.
func GenerateAPIKeySecret() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("failed to generate key secret: %w", err)
	}
	return hex.EncodeToString(b), nil
}
