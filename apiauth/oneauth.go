package apiauth

import (
	"strconv"
	"strings"
	"time"

	"go.opentelemetry.io/otel/trace"

	"github.com/panyam/oneauth/core"
	"github.com/panyam/oneauth/keys"
)

// OneAuth is the transport-independent core of the authentication system.
// It composes focused interfaces (Option A — no god object) and wires
// hooks for lifecycle callbacks.
//
// Use NewOneAuth to create an instance with all dependencies wired.
// Transport bindings (HTTP handlers, gRPC interceptors, MCP auth) are
// thin wrappers over these interfaces.
//
// Library usage (no HTTP):
//
//	oa := apiauth.NewOneAuth(apiauth.OneAuthConfig{...})
//	token, _, _ := oa.Issuer.CreateAccessToken("alice", []string{"read"}, nil)
//	info, _ := oa.Validator.ValidateToken(token)
//	result, _ := oa.Introspector.Introspect(token)
//	oa.Revoker.Revoke(token, "access_token")
//
// See: https://github.com/panyam/oneauth/issues/110
type OneAuth struct {
	// Core operation interfaces — each has minimal dependencies.
	Issuer        TokenIssuer
	Validator     TokenValidator
	Introspector  TokenIntrospector
	Revoker       TokenRevoker
	Authenticator ClientAuthenticator

	// Per-grant interfaces. Nil when the corresponding store / config
	// is not wired — the TokenEndpointHandler returns
	// unsupported_grant_type for any grant whose Granter is nil.
	AuthorizationCodeGranter AuthorizationCodeGranter
	DeviceCodeGranter        DeviceCodeGranter
	JwtBearerGranter         JwtBearerGranter
	TokenExchanger           TokenExchanger
	PasswordGranter          PasswordGranter

	// Shared state — available for transport bindings that need direct access.
	KeyStore     keys.KeyStorage
	Blacklist    core.TokenBlacklist
	RefreshStore core.RefreshTokenStore
	// RefreshExpiry is OneAuthConfig.RefreshExpiry, read by the token
	// endpoint's password grant.
	RefreshExpiry time.Duration

	// Stores backing the new grant flows. Exposed on OneAuth so
	// transport bindings (DeviceVerificationHandler, the consent
	// screens) can write to them — the granter implementations only
	// read.
	AuthorizationCodeStore core.AuthorizationCodeStore
	DeviceAuthStore        core.DeviceAuthorizationStore
	AppStore               core.AppRegistrationStore

	// AllowPlainPKCE mirrors OneAuthConfig.AllowPlainPKCE. Exposed so
	// transport bindings (MountAuthorize, AS metadata derivation) can
	// read the AS-wide policy without re-plumbing the flag through
	// every config call site.
	AllowPlainPKCE bool

	// PKCEPolicy mirrors OneAuthConfig.PKCEPolicy, for MountAuthorize.
	PKCEPolicy PKCEPolicy

	// AllowImplicit mirrors OneAuthConfig.AllowImplicit, for MountAuthorize.
	AllowImplicit bool

	// AcceptedAudiences is the set of URLs the token endpoint will
	// accept as the `aud` claim of a private_key_jwt / client_secret_jwt
	// client assertion (OIDC Core §9). Echoed into the granters so they
	// can validate confidential-client assertions.
	AcceptedAudiences []string

	// AllowedResources is OneAuthConfig.AllowedResources.
	AllowedResources []string

	// TrustedProxies is OneAuthConfig.TrustedProxies. The handlers OneAuth
	// builds copy it.
	TrustedProxies core.TrustedProxies

	// IssuerURL is OneAuthConfig.Issuer. With no AcceptedAudiences the
	// token endpoint accepts it as a client-assertion aud (RFC 7523 §3).
	IssuerURL string

	// FAPI2 is OneAuthConfig.FAPI2: the FAPI 2.0 Security Profile is in
	// force. MountAuthorize reads it to require PAR and cap lifetimes.
	FAPI2 bool

	// DPoP mirrors OneAuthConfig.DPoP. Exposed so transport bindings
	// read the AS-wide policy without re-plumbing it: the token endpoint
	// validates proofs through it, and AS metadata derivation reads its
	// SigningAlgValuesSupported.
	DPoP *DPoPProofValidator

	// RequireDPoP mirrors OneAuthConfig.RequireDPoP.
	RequireDPoP bool

	// OIDC mirrors OneAuthConfig.OIDC, nil when OpenID Connect is off.
	// UserinfoHTTPHandler reads its UserClaims.
	OIDC *OIDCConfig

	// IDTokenIssuer mints the ID tokens the authorization-code grant
	// returns for an `openid` scope. Nil when OIDC is off.
	IDTokenIssuer IDTokenIssuer

	// AuthorizationResponseSigner signs JARM authorization responses. Nil
	// when OneAuthConfig.JARM is.
	AuthorizationResponseSigner AuthorizationResponseSigner

	// RequestObjects verifies RFC 9101 request objects at PAR and
	// /authorize. Nil when OneAuthConfig.JAR is.
	RequestObjects *RequestObjectVerifier

	// Hooks — lifecycle callbacks grouped by concern.
	Hooks Hooks
}

// OneAuthConfig holds the dependencies for creating a OneAuth instance.
type OneAuthConfig struct {
	// Key management
	KeyStore keys.KeyStorage // required — stores client keys

	// FAPI2 holds the server to the FAPI 2.0 Security Profile (§5.3.2):
	// DPoP-bound tokens only (RequireDPoP), no refresh-token rotation,
	// client authentication by private_key_jwt only with the issuer as the
	// assertion's sole aud (a string), no password grant, and no public
	// clients at the token endpoint. MountAuthorize adds PAR-only requests
	// and code / request_uri lifetimes of at most 60 seconds. DPoP must be
	// set too, or every token request is refused.
	FAPI2 bool

	// KidStore holds keys retired by a rotation for their grace period
	// (AppRegistrar.KidStore writes them). The validator looks a token's
	// kid up in KeyStore first and here second, so tokens signed just
	// before a rotation keep verifying until the grace period ends. Nil
	// means a rotated key stops verifying at once.
	KidStore keys.KidStorage

	// Signing configuration
	SigningKey any    // []byte for HS256, *rsa.PrivateKey for RS256, etc.
	SigningAlg string // "HS256", "RS256", "PS256", "ES256" — default "HS256"

	// VerifyKey is the public key for asymmetric token validation.
	// When SigningKey is a private key (RS256 / ES256), VerifyKey is
	// the matching public key handed to the validator. When SigningKey
	// is a []byte HS256 secret, VerifyKey is ignored. Nil + asymmetric
	// SigningKey causes the validator to fall back to KeyStore-based
	// key lookup.
	VerifyKey any

	// SigningKeySource, when set, supplies the signing key in place of
	// SigningKey, SigningAlg and VerifyKey, read on every token, so the
	// key can rotate while the server runs (RotatingSigningKey, issue 507).
	// Access tokens, ID tokens and the validator's own key all follow it.
	SigningKeySource SigningKeySource

	// OwnKeyClientID is the KeyStore client_id the AS registers its own
	// public keys under, current and retired. A token verified by a key
	// with that client_id is the AS's own and skips the tenant check
	// whichever client it names, so tokens signed before a rotation keep
	// verifying through the KidStore. Empty exempts only the current key.
	OwnKeyClientID string

	// JWT configuration
	Issuer       string        // JWT iss claim
	Audience     string        // JWT aud claim (optional)
	AccessExpiry time.Duration // default 15 minutes

	// RefreshExpiry is how long a new refresh token lives, on every grant
	// that issues one. Zero uses core.TokenExpiryRefreshToken (7 days).
	// Rotation keeps the first token's expiry, so this bounds the whole
	// family (RFC 9700 §4.14.2); it is how often a user signs in again.
	RefreshExpiry time.Duration

	// AudienceFunc, when non-nil, is consulted per token mint and per
	// validation in addition to Audience. The returned string takes
	// precedence over Audience whenever it is non-empty; an empty
	// return falls back to Audience.
	//
	// Use this when the audience cannot be known at construction
	// time. The canonical case is an in-process AS that needs to mint
	// tokens whose aud equals a resource server URL that is itself
	// only allocated later (e.g., by `httptest.NewServer` on the RS
	// side). Build the AS once, then teach the closure to look up
	// the current value when the RS comes online.
	//
	// Production deployments where the audience is a stable
	// configuration value should leave AudienceFunc nil and set
	// Audience directly. Lazy resolution adds one function call per
	// mint / validation — small but not free.
	//
	// Concurrency: AudienceFunc is invoked from the request-serving
	// goroutine. Callers backing it with mutable state must guard
	// the state themselves.
	AudienceFunc func() string

	// Token lifecycle
	Blacklist    core.TokenBlacklist    // for access token revocation (optional)
	RefreshStore core.RefreshTokenStore // for refresh token management (optional)

	// Password grant callbacks (optional — only needed if password grant is used)
	ValidateCredentials CredentialsValidator      // validates username/password
	GetSubjectScopes    core.GetSubjectScopesFunc // returns allowed scopes for the subject (user ID or client_id)

	// CustomClaims is called during access-token issuance to inject additional
	// non-standard claims into the JWT. Standard JWT claims (sub, iss, aud,
	// exp, iat, type, scopes, jti, authorization_details) cannot be overridden.
	CustomClaims CustomClaimsFunc

	// Authenticator overrides the default KeyStore-backed
	// ClientAuthenticator. Nil keeps the default behavior
	// (KeyStore-based secret + private_key_jwt assertion validation).
	Authenticator ClientAuthenticator

	// ClientJWKSFetcher fetches the key sets of private_key_jwt clients
	// registered with jwks_uri (issue 507), for the default authenticator.
	// Nil means a default ClientJWKSFetcher, which dials no private address.
	ClientJWKSFetcher *ClientJWKSFetcher

	// AcceptedAudiences is the set of URLs the token endpoint will
	// accept as the `aud` claim of a private_key_jwt / client_secret_jwt
	// client assertion. Typically the token endpoint URL plus the AS
	// issuer URL. Empty falls back to the request URL.
	AcceptedAudiences []string

	// TrustedProxies are the reverse proxies in front of the AS. When
	// AcceptedAudiences is empty, the token, PAR, introspection and
	// revocation endpoints derive the client-assertion audience from the
	// request, and a trusted proxy's X-Forwarded-Proto: https makes it an
	// https URL (issue 541). The token endpoint also reads X-Forwarded-For
	// from them for rate limiting. Empty trusts no forwarded header.
	TrustedProxies core.TrustedProxies

	// AllowedResources are the RFC 8707 resource indicators the AS issues
	// tokens for, such as the URLs of the MCP servers it fronts. A client
	// names one with `resource` on the client_credentials, authorization
	// code (at /authorize) or refresh request, and the access token's aud
	// becomes that resource, so it can't be replayed at another resource
	// server. A resource not listed, or one with a fragment, is
	// invalid_target. A code's resources stay with its refresh token, and a
	// later token request may narrow them but not widen them (§2.2).
	//
	// A token exchange checks its `resource` and `audience` against this
	// list and Audience, and refuses any other, even when the list is empty.
	// The other grants ignore `resource` when it is empty, and tokens carry
	// Audience.
	AllowedResources []string

	// PasswordGranter, when non-nil, opts the AS into OAuth 2.0 RFC 6749
	// §4.3 Resource Owner Password Credentials grant. OAuth 2.1 §7.6
	// retired ROPC (clients see the user's primary credentials; defeats
	// federation, blocks MFA and step-up auth); leaving this nil is
	// strict-2.1 compliance — the token endpoint returns
	// `unsupported_grant_type` for grant_type=password. Wire
	// apiauth.NewPasswordGranter to opt in for legacy OAuth 2.0 fleets
	// that must keep ROPC. Per capability-gating umbrella #344.
	//
	// AS metadata `grant_types_supported` must include "password" only
	// when this slot is wired; the caller wires the advertised list
	// when building ASServerMetadata.
	PasswordGranter PasswordGranter

	// Authorization code grant (RFC 6749 §4.1). When AuthorizationCodeStore
	// is non-nil the token endpoint accepts grant_type=authorization_code.
	AuthorizationCodeStore core.AuthorizationCodeStore

	// AllowPlainPKCE permits `code_challenge_method=plain` per RFC 7636
	// §4.4 on the /authorize endpoint. OAuth 2.1 §7.5 retired plain;
	// leaving this false (default) keeps OneAuth strict-2.1. Set true to
	// support OAuth 2.0 fleets that have legacy clients unable to
	// compute SHA-256. AS metadata derivation should reflect the flag
	// (`code_challenge_methods_supported` = ["S256"] when false,
	// ["S256", "plain"] when true) — callers wire this when building
	// the ASServerMetadata struct.
	//
	// Per capability-gating umbrella #344.
	AllowPlainPKCE bool

	// AllowImplicit serves the OIDC implicit flow (OIDC Core §3.2, issue
	// 507): response_type "id_token" or "id_token token", tokens returned
	// in the redirect's fragment, for a client registered for that type.
	// RFC 9700 §2.1.2 and OAuth 2.1 advise against implicit, since tokens
	// pass through the browser's URL, so it is off by default and needs
	// both this and the client's registration. It needs OIDC, and FAPI2
	// forbids it; NewOneAuth panics on either.
	AllowImplicit bool

	// ClientIDMetadataDocuments lets a client use an https URL it controls
	// as its client_id (draft-ietf-oauth-client-id-metadata-document-03,
	// issue 532). NewOneAuth wraps AppStore in a CIMDAppStore, which fetches
	// and validates the client's metadata from that URL. The fetch uses
	// ClientJWKSFetcher's AllowPrivateHosts, RootCAs and HTTPClient. The AS
	// metadata should then carry client_id_metadata_document_supported
	// (ASServerMetadata.ClientIDMetadataDocumentSupported). Off by default.
	// FAPI 2.0 needs registered confidential clients, so FAPI2 forbids it;
	// NewOneAuth panics on both.
	ClientIDMetadataDocuments bool

	// PKCEPolicy says which clients must send a PKCE code_challenge. The
	// zero value, PKCERequired, requires it from every client (OAuth 2.1).
	// PKCEOptionalForConfidential lets registered confidential clients
	// omit it, as OpenID Connect Core and OAuth 2.0 allow. FAPI2 requires
	// PKCE, so NewOneAuth panics when FAPI2 is set with any other policy.
	PKCEPolicy PKCEPolicy

	// Device authorization grant (RFC 8628). When DeviceAuthStore is
	// non-nil the token endpoint accepts grant_type=...:device_code.
	DeviceAuthStore core.DeviceAuthorizationStore

	// AppStore drives confidential-client enforcement on the device-
	// code (issue 266) and authorization-code redemption paths.
	AppStore core.AppRegistrationStore

	// TrustedAssertionIssuers lists upstream IdPs whose JWT assertions
	// the token endpoint accepts for the jwt-bearer (RFC 7523 §2.1)
	// and token-exchange (RFC 8693) grants. Empty disables both, unless
	// ExchangeOwnTokens turns token exchange on.
	TrustedAssertionIssuers []TrustedAssertionIssuer

	// ExchangeOwnTokens lets a client exchange an access token this AS
	// issued (subject_token_type access_token), and turns on the
	// token-exchange grant without any TrustedAssertionIssuers. An agent that
	// signed a user in uses it to get a token for each server it calls. List
	// those servers in AllowedResources.
	//
	// The client must be the one the token was issued to, or be named in its
	// aud. The new token expires no later than the original. Off by default
	// (#344).
	ExchangeOwnTokens bool

	// TokenExchangePolicy, when set, decides on every token exchange that
	// passed the built-in checks. Without one, an actor is accepted only when
	// the subject token's may_act claim names it. See TokenExchangePolicyFunc.
	TokenExchangePolicy TokenExchangePolicyFunc

	// IDJAGIssuer, when non-nil, opts the token-exchange grant into
	// issuing ID-JAGs (requested_token_type=...:id-jag) for the MCP
	// Enterprise-Managed Authorization flow (SEP-990). Nil (default)
	// rejects id-jag requests with invalid_request — minting a
	// cross-domain authorization grant is a sensitive capability, off by
	// default per the capability-gating convention (#344). Wire
	// apiauth.NewJWTIDJAGIssuer (signed with the IdP key) to opt in. Only
	// consulted when TrustedAssertionIssuers is non-empty.
	IDJAGIssuer IDJAGIssuer

	// IDJAGReplayStore enforces single-use on redeemed ID-JAGs (they are
	// single-use per draft-ietf-oauth-identity-assertion-authz-grant).
	// Nil falls back to an in-process in-memory store; supply a
	// distributed implementation for multi-node deployments. Only
	// consulted when TrustedAssertionIssuers is non-empty.
	IDJAGReplayStore JTIStore

	// DPoP, when non-nil, opts the AS into RFC 9449 sender-constrained
	// tokens: the token endpoint validates a DPoP proof on any request
	// that carries one and binds the issued tokens to the proof key
	// (`cnf.jkt`, `token_type: DPoP`). Nil (default) keeps the AS
	// bearer-only and makes it ignore DPoP headers, per the
	// capability-gating convention (#344). Build one with
	// NewDPoPProofValidator.
	//
	// Issuance only. Enforcing the binding on resource requests is the
	// middleware's half (APIMiddleware.DPoP).
	DPoP *DPoPProofValidator

	// RequireDPoP makes the token endpoint refuse every token request that
	// carries no DPoP proof, with 400 invalid_dpop_proof, so the AS only
	// ever issues sender-constrained access tokens (FAPI 2.0 §5.3.2.1).
	// False keeps DPoP per-request opt-in, except for clients registered
	// with core.AppRegistration.DPoPBoundAccessTokens (RFC 9449 §5.2),
	// which are held to it individually whenever AppStore is set.
	//
	// Requires DPoP. With no validator to check proofs the token endpoint
	// can issue nothing, so it answers server_error rather than falling
	// back to bearer tokens.
	RequireDPoP bool

	// DisableRefreshTokenRotation keeps a refresh token in use across
	// refreshes instead of replacing it on every one. FAPI 2.0 §5.3.2.1
	// says the AS shall not rotate refresh tokens outside extraordinary
	// circumstances: with rotation, a client whose refresh response is
	// lost holds a used token, and presenting it again revokes the whole
	// family. False (the default) rotates, with that reuse detection,
	// as RFC 9700 §4.14 recommends for public clients.
	//
	// With rotation off the refresh response carries no refresh_token
	// (RFC 6749 §6 lets the client keep the one it has), the token keeps
	// its original expiry, and the client and DPoP checks still apply on
	// every use. A revoked token (logout, revocation) is still refused.
	DisableRefreshTokenRotation bool

	// TracerProvider opts the validator's signature-verify hot path
	// into SEP-414 tracing. Nil keeps it on the no-op fast path.
	TracerProvider trace.TracerProvider

	// JARM, when non-nil, turns on signed authorization responses: a
	// client asking for response_mode=jwt (or query.jwt, fragment.jwt,
	// form_post.jwt) gets the response as one JWT signed with SigningKey.
	// NewOneAuth panics on an HS256 secret or an empty Issuer, since a
	// client verifies the response against the JWKS and checks its iss.
	//
	// See: https://openid.net/specs/oauth-v2-jarm.html
	JARM *JARMConfig

	// JAR, when non-nil, accepts authorization requests sent as signed
	// request objects (RFC 9101) at PAR and /authorize, verified against
	// the keys each client registered for private_key_jwt. Under FAPI2
	// the FAPI 2.0 Message Signing rules apply too.
	//
	// See: https://www.rfc-editor.org/rfc/rfc9101
	JAR *JARConfig

	// OIDC, when non-nil, turns on OpenID Connect Core: the
	// authorization-code grant returns an ID token whenever the granted
	// scope includes "openid", and UserinfoHTTPHandler serves the user's
	// claims. Nil (the default) treats "openid" as an ordinary scope.
	//
	// ID tokens are signed with SigningKey, which must be an RS256, PS256
	// or ES256 private key. NewOneAuth panics on an HS256 secret, because
	// OIDC Core §10.1 signs an HMAC ID token with the client's own secret
	// and a shared one would let every resource server forge ID tokens.
	OIDC *OIDCConfig

	// Hooks — lifecycle callbacks
	Hooks Hooks
}

// NewOneAuth creates a fully wired OneAuth instance.
// All implementations receive only the interfaces they need.
func NewOneAuth(cfg OneAuthConfig) *OneAuth {
	if !cfg.PKCEPolicy.Valid() {
		panic("apiauth: NewOneAuth: unknown PKCEPolicy " + string(cfg.PKCEPolicy))
	}
	if cfg.FAPI2 && cfg.PKCEPolicy != PKCERequired {
		// FAPI 2.0 Security Profile §5.3.2.2 requires PKCE with S256.
		panic("apiauth: NewOneAuth: FAPI2 requires PKCE, so PKCEPolicy must be PKCERequired")
	}
	if cfg.FAPI2 {
		// FAPI 2.0 Security Profile §5.3.2.1: sender-constrained tokens
		// only, no refresh-token rotation, and the issuer as the sole
		// client-assertion audience.
		cfg.RequireDPoP = true
		cfg.DisableRefreshTokenRotation = true
		cfg.AcceptedAudiences = []string{cfg.Issuer}
	}
	if cfg.SigningKeySource != nil {
		cfg.SigningKey, cfg.SigningAlg = cfg.SigningKeySource.CurrentSigningKey()
		cfg.VerifyKey, _ = verifyKeyAndKid(cfg.SigningKey, cfg.SigningAlg)
	}
	signingAlg := cfg.SigningAlg
	if signingAlg == "" {
		signingAlg = "HS256"
	}

	if cfg.ClientIDMetadataDocuments {
		if cfg.FAPI2 {
			panic("apiauth: NewOneAuth: FAPI 2.0 allows registered confidential clients only; unset ClientIDMetadataDocuments")
		}
		cfg.AppStore = newCIMDAppStore(cfg, signingAlg)
	}
	if cfg.AllowImplicit && cfg.OIDC == nil {
		panic("apiauth: NewOneAuth: AllowImplicit needs OIDC, since the implicit flow returns an ID token")
	}
	if cfg.AllowImplicit && cfg.FAPI2 {
		panic("apiauth: NewOneAuth: FAPI 2.0 forbids the implicit flow; unset AllowImplicit")
	}
	var idTokens IDTokenIssuer
	if cfg.OIDC != nil && len(cfg.OIDC.PairwiseSalt) > 0 && len(cfg.OIDC.PairwiseSalt) < MinPairwiseSaltLen {
		panic("apiauth: NewOneAuth: OIDC.PairwiseSalt must be at least " + strconv.Itoa(MinPairwiseSaltLen) + " bytes")
	}
	if cfg.OIDC != nil {
		var err error
		idTokens, err = NewJWTIDTokenIssuer(JWTIDTokenIssuerConfig{
			SigningKeySource: cfg.SigningKeySource,
			SigningKey:       cfg.SigningKey,
			SigningAlg:       signingAlg,
			Issuer:           cfg.Issuer,
			Expiry:           cfg.OIDC.IDTokenExpiry,
			UserClaims:       cfg.OIDC.UserClaims,
			SubjectForClient: clientSubjects(cfg.AppStore, cfg.OIDC.PairwiseSalt),
		})
		if err != nil {
			panic("apiauth: NewOneAuth: OIDC: " + err.Error())
		}
	}

	var responseSigner AuthorizationResponseSigner
	if cfg.JARM != nil {
		responseSigner = cfg.JARM.Signer
		if responseSigner == nil {
			var err error
			responseSigner, err = NewJWTAuthorizationResponseSigner(JWTAuthorizationResponseSignerConfig{
				SigningKey:       cfg.SigningKey,
				SigningAlg:       signingAlg,
				SigningKeySource: cfg.SigningKeySource,
				Issuer:           cfg.Issuer,
				Expiry:           cfg.JARM.Expiry,
			})
			if err != nil {
				panic("apiauth: NewOneAuth: JARM: " + err.Error())
			}
		}
	}

	var requestObjects *RequestObjectVerifier
	if cfg.JAR != nil {
		requestObjects = NewRequestObjectVerifier(cfg.KeyStore, cfg.AppStore, cfg.ClientJWKSFetcher)
		requestObjects.Issuer = cfg.Issuer
		requestObjects.FAPI2 = cfg.FAPI2
		requestObjects.RequireSignedRequestObject = cfg.JAR.RequireSignedRequestObject
		requestObjects.SigningAlgs = RequestObjectSigningAlgsFor(cfg.JAR, cfg.FAPI2)
		for _, alg := range requestObjects.SigningAlgs {
			if alg == "none" || strings.HasPrefix(alg, "HS") {
				panic("apiauth: NewOneAuth: JAR.SigningAlgs: " + alg + " is not allowed; a request object must carry the client's own signature")
			}
		}
		if cfg.Issuer == "" {
			panic("apiauth: NewOneAuth: JAR needs Issuer, which a request object's aud must name")
		}
	}

	// Wire the issuer — needs signing config + client key lookup + refresh store
	issuer := NewJWTIssuer(JWTIssuerConfig{
		SigningKeySource:    cfg.SigningKeySource,
		SigningKey:          cfg.SigningKey,
		SigningAlg:          signingAlg,
		Issuer:              cfg.Issuer,
		Audience:            cfg.Audience,
		AudienceFunc:        cfg.AudienceFunc,
		AccessExpiry:        cfg.AccessExpiry,
		ClientKeyLookup:     cfg.KeyStore, // KeyStorage implements KeyLookup
		RefreshStore:        cfg.RefreshStore,
		ValidateCredentials: cfg.ValidateCredentials,
		GetSubjectScopes:    cfg.GetSubjectScopes,
		CustomClaims:        cfg.CustomClaims,
		Hooks:               cfg.Hooks.Token,

		DisableRefreshTokenRotation: cfg.DisableRefreshTokenRotation,
		Blacklist:                   cfg.Blacklist,
		IDTokens:                    idTokens,
		AllowedResources:            cfg.AllowedResources,
	})

	// Wire the validator — needs read-only key lookup + blacklist.
	// SigningKey carries through so HS256 single-tenant deployments
	// (KeyStore is nil) can still validate their own tokens. For
	// asymmetric setups VerifyKey (the public key) takes precedence
	// over SigningKey so the validator never needs the private key.
	validatorKey := any(cfg.VerifyKey)
	if validatorKey == nil {
		validatorKey = cfg.SigningKey
	}
	// Current keys first, then keys still inside a rotation grace period.
	var keyLookup keys.KeyLookup
	switch {
	case cfg.KeyStore != nil && cfg.KidStore != nil:
		keyLookup = &keys.CompositeKeyLookup{Lookups: []keys.KeyLookup{cfg.KeyStore, cfg.KidStore}}
	case cfg.KeyStore != nil:
		keyLookup = cfg.KeyStore
	case cfg.KidStore != nil:
		keyLookup = cfg.KidStore
	}
	validatorConfig := JWTValidatorConfig{
		SigningKeySource: cfg.SigningKeySource,
		OwnKeyClientID:   cfg.OwnKeyClientID,
		KeyLookup:        keyLookup,
		SigningKey:       validatorKey,
		SigningAlg:       signingAlg,
		Blacklist:        cfg.Blacklist,
		Issuer:           cfg.Issuer,
		Audience:         cfg.Audience,
		AudienceFunc:     cfg.AudienceFunc,
		Hooks:            cfg.Hooks.Security,
		TracerProvider:   cfg.TracerProvider,
	}
	validator := NewJWTValidator(validatorConfig)

	// Wire the introspector — the validator, plus the refresh store so
	// refresh tokens can be introspected too (RFC 7662 §2.1)
	introspector := NewTokenIntrospectorWithRefreshStore(validator, cfg.RefreshStore)

	// Wire the revoker — the validator checks an access token before its
	// jti is blacklisted
	revoker := NewTokenRevoker(TokenRevokerConfig{
		Blacklist:    cfg.Blacklist,
		RefreshStore: cfg.RefreshStore,
		Validator:    validator,
		Hooks:        cfg.Hooks.Token,
	})

	// Wire the client authenticator — caller override wins so deployments
	// can swap in private_key_jwt / federated client auth.
	authenticator := cfg.Authenticator
	if authenticator == nil {
		// Bind the presented client-auth method to the registered
		// token_endpoint_auth_method when an AppStore is wired (issue 360).
		authenticator = NewClientAuthenticatorWithOptions(cfg.KeyStore, ClientAuthenticatorOptions{AppStore: cfg.AppStore, JWKSFetcher: cfg.ClientJWKSFetcher})
	}
	if cfg.FAPI2 {
		authenticator = &fapiClientAuthenticator{inner: authenticator}
	}

	// Per-grant Granters. Nil when the corresponding store / config is
	// not wired; TokenEndpointHandler maps a nil Granter to
	// unsupported_grant_type for that grant_type.
	var authCodeGranter AuthorizationCodeGranter
	if cfg.AuthorizationCodeStore != nil {
		g := newAuthorizationCodeGranter(
			cfg.AuthorizationCodeStore,
			cfg.AppStore,
			authenticator,
			issuer,
			cfg.RefreshStore,
			cfg.Blacklist,
		)
		g.IDTokens = idTokens
		g.PKCEPolicy = cfg.PKCEPolicy
		g.allowedResources = cfg.AllowedResources
		g.refreshExpiry = cfg.RefreshExpiry
		authCodeGranter = g
	}
	var deviceGranter DeviceCodeGranter
	if cfg.DeviceAuthStore != nil {
		g := NewDeviceCodeGranter(
			cfg.DeviceAuthStore,
			cfg.AppStore,
			authenticator,
			issuer,
			cfg.RefreshStore,
		).(*deviceCodeGranter)
		g.allowedResources = cfg.AllowedResources
		g.refreshExpiry = cfg.RefreshExpiry
		deviceGranter = g
	}
	var jwtBearerGranter JwtBearerGranter
	var tokenExchanger TokenExchanger
	if len(cfg.TrustedAssertionIssuers) > 0 {
		jwtBearerGranter = NewJwtBearerGranter(JwtBearerGranterConfig{
			TrustedIssuers:  cfg.TrustedAssertionIssuers,
			DefaultAudience: cfg.Audience,
			DefaultIssuer:   cfg.Issuer,
			Issuer:          issuer,
			ReplayStore:     cfg.IDJAGReplayStore,
			AppStore:        cfg.AppStore,
			Authenticator:   authenticator,
		})
	}
	if len(cfg.TrustedAssertionIssuers) > 0 || cfg.ExchangeOwnTokens {
		var ownTokens TokenValidator
		if cfg.ExchangeOwnTokens {
			own := validatorConfig
			own.OwnKeysOnly = true
			own.Audience, own.AudienceFunc = "", nil
			ownTokens = NewJWTValidator(own)
		}
		tokenExchanger = NewTokenExchanger(TokenExchangerConfig{
			TrustedIssuers:   cfg.TrustedAssertionIssuers,
			OwnTokens:        ownTokens,
			Policy:           cfg.TokenExchangePolicy,
			DefaultAudience:  cfg.Audience,
			DefaultIssuer:    cfg.Issuer,
			Issuer:           issuer,
			IDJAGIssuer:      cfg.IDJAGIssuer,
			AllowedResources: cfg.AllowedResources,
			AppStore:         cfg.AppStore,
			Authenticator:    authenticator,
		})
	}

	oa := &OneAuth{
		IssuerURL:                cfg.Issuer,
		FAPI2:                    cfg.FAPI2,
		RefreshExpiry:            cfg.RefreshExpiry,
		Issuer:                   issuer,
		Validator:                validator,
		Introspector:             introspector,
		Revoker:                  revoker,
		Authenticator:            authenticator,
		AuthorizationCodeGranter: authCodeGranter,
		DeviceCodeGranter:        deviceGranter,
		JwtBearerGranter:         jwtBearerGranter,
		TokenExchanger:           tokenExchanger,
		PasswordGranter:          cfg.PasswordGranter,
		KeyStore:                 cfg.KeyStore,
		Blacklist:                cfg.Blacklist,
		RefreshStore:             cfg.RefreshStore,
		AuthorizationCodeStore:   cfg.AuthorizationCodeStore,
		DeviceAuthStore:          cfg.DeviceAuthStore,
		AppStore:                 cfg.AppStore,
		AllowPlainPKCE:           cfg.AllowPlainPKCE,
		AllowImplicit:            cfg.AllowImplicit,
		PKCEPolicy:               cfg.PKCEPolicy,
		AcceptedAudiences:        cfg.AcceptedAudiences,
		TrustedProxies:           cfg.TrustedProxies,
		AllowedResources:         cfg.AllowedResources,
		DPoP:                     cfg.DPoP,
		RequireDPoP:              cfg.RequireDPoP,
		OIDC:                     cfg.OIDC,
		IDTokenIssuer:            idTokens,
		Hooks:                    cfg.Hooks,

		AuthorizationResponseSigner: responseSigner,
		RequestObjects:              requestObjects,
	}
	return oa
}

// AuthorizationSigningAlgs lists the algorithms JARM authorization
// responses are signed with, for authorization_signing_alg_values_supported
// in AS metadata. It is nil when OneAuthConfig.JARM is.
func (oa *OneAuth) AuthorizationSigningAlgs() []string {
	if oa.AuthorizationResponseSigner == nil {
		return nil
	}
	return oa.AuthorizationResponseSigner.AuthorizationSigningAlgs()
}

// RequestObjectSigningAlgsFor is the algorithms request objects may be
// signed with under jar: its SigningAlgs, or else PS256, ES256 and EdDSA
// under FAPI 2.0 and DefaultRequestObjectSigningAlgs otherwise. Nil jar
// gives nil. A server that builds its AS metadata from its own config,
// as cmd/oneauth-server does, advertises this.
func RequestObjectSigningAlgsFor(jar *JARConfig, fapi2 bool) []string {
	switch {
	case jar == nil:
		return nil
	case len(jar.SigningAlgs) > 0:
		return jar.SigningAlgs
	case fapi2:
		return fapi2AssertionAlgs
	}
	return DefaultRequestObjectSigningAlgs
}

// RequestObjectSigningAlgs lists the algorithms request objects may be
// signed with, for request_object_signing_alg_values_supported in AS
// metadata and for admin.AppRegistrar.RequestObjectSigningAlgs. It is nil
// when OneAuthConfig.JAR is.
func (oa *OneAuth) RequestObjectSigningAlgs() []string {
	if oa.RequestObjects == nil {
		return nil
	}
	return oa.RequestObjects.SigningAlgs
}

// UserinfoSigningAlgs lists the algorithms the userinfo endpoint signs
// with, for userinfo_signing_alg_values_supported in discovery and for
// admin.AppRegistrar.UserinfoSigningAlgs. It is nil when OIDC is off or
// the IDTokenIssuer is not a UserinfoSigner.
func (oa *OneAuth) UserinfoSigningAlgs() []string {
	if signer, ok := oa.IDTokenIssuer.(UserinfoSigner); ok {
		return signer.UserinfoSigningAlgs()
	}
	return nil
}

// --- HTTP Convenience Methods ---
// These create HTTP handlers wired to the OneAuth core interfaces.
// Use these when mounting endpoints on an HTTP mux.

// SessionsHTTPHandler returns a SessionsHandler for /api/logout,
// /api/logout-all, and /api/sessions. RefreshStore must be set on the
// OneAuth instance. The handler blacklists the access tokens of the
// sessions it ends when OneAuthConfig.Blacklist is set.
func (oa *OneAuth) SessionsHTTPHandler() *SessionsHandler {
	h := NewSessionsHandler(oa.RefreshStore, oa.Hooks.Token)
	h.Blacklist = oa.Blacklist
	return h
}

// APIKeysHTTPHandler returns an APIKeysHandler for /api/keys{,/{id}}.
// The supplied APIKeyStore is wired into the returned handler;
// OneAuthConfig does not carry it because it isn't an OAuth concern.
func (oa *OneAuth) APIKeysHTTPHandler(store core.APIKeyStore, getSubjectScopes core.GetSubjectScopesFunc) *APIKeysHandler {
	return NewAPIKeysHandler(store, getSubjectScopes)
}

// IntrospectionHTTPHandler returns an http.Handler for POST /oauth/introspect.
func (oa *OneAuth) IntrospectionHTTPHandler() *IntrospectionHandler {
	return &IntrospectionHandler{
		Introspector:      oa.Introspector,
		Authenticator:     oa.Authenticator,
		AcceptedAudiences: oa.AcceptedAudiences,
		TrustedProxies:    oa.TrustedProxies,
	}
}

// RevocationHTTPHandler returns an http.Handler for POST /oauth/revoke.
func (oa *OneAuth) RevocationHTTPHandler() *RevocationHandler {
	return &RevocationHandler{
		Revoker:           oa.Revoker,
		Authenticator:     oa.Authenticator,
		AppStore:          oa.AppStore,
		AcceptedAudiences: oa.AcceptedAudiences,
		TrustedProxies:    oa.TrustedProxies,
	}
}

// HTTPMiddleware returns an APIMiddleware wired to the OneAuth TokenValidator.
// Use this for protecting resource endpoints.
func (oa *OneAuth) HTTPMiddleware() *APIMiddleware {
	return &APIMiddleware{
		Validator: oa.Validator,
		Blacklist: oa.Blacklist,
		KeyStore:  oa.KeyStore,
	}
}

// newCIMDAppStore wraps cfg.AppStore for OneAuthConfig.ClientIDMetadataDocuments,
// with the grant and response types this configuration serves.
func newCIMDAppStore(cfg OneAuthConfig, signingAlg string) *CIMDAppStore {
	store := &CIMDAppStore{
		AppRegistrationStore: cfg.AppStore,
		Issuer:               cfg.Issuer,
		GrantTypes:           []string{AuthorizationCodeGrantType, "refresh_token"},
		ResponseTypes:        []string{"code"},
	}
	// The algorithms the AS signs userinfo and JARM responses with, as
	// NewOneAuth builds those signers: the AS key's, or a custom JARM
	// signer's own.
	if cfg.OIDC != nil {
		store.UserinfoSigningAlgs = []string{signingAlg}
	}
	if cfg.JARM != nil {
		store.AuthorizationSigningAlgs = []string{signingAlg}
		if cfg.JARM.Signer != nil {
			store.AuthorizationSigningAlgs = cfg.JARM.Signer.AuthorizationSigningAlgs()
		}
	}
	if cfg.DeviceAuthStore != nil {
		store.GrantTypes = append(store.GrantTypes, DeviceCodeGrantType)
	}
	if cfg.AllowImplicit {
		store.GrantTypes = append(store.GrantTypes, "implicit")
		store.ResponseTypes = append(store.ResponseTypes, ResponseTypeIDToken, ResponseTypeIDTokenToken)
	}
	if f := cfg.ClientJWKSFetcher; f != nil {
		store.AllowPrivateHosts = f.AllowPrivateHosts
		store.RootCAs = f.RootCAs
		store.HTTPClient = f.HTTPClient
	}
	return store
}
