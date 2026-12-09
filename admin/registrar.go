package admin

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/panyam/oneauth/core"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/panyam/oneauth/keys"
	"github.com/panyam/oneauth/utils"
)

// validateBackchannelLogoutURI enforces the OIDC Back-Channel Logout 1.0 §2.2
// rule that the registered receiver URI MUST be an absolute URL with a scheme
// component and MUST NOT contain a fragment. It is also the registration-time
// SSRF guard: when allowPrivate is false (the default), a literal-IP host
// MUST NOT resolve to a loopback / private / link-local / unspecified /
// multicast address — otherwise an unauthenticated client could register a
// URI that, on session revoke, makes the AS POST to internal services on
// its behalf. Empty input is valid (BCL disabled for this client).
//
// Hostnames that are not literal IPs are accepted here without DNS lookup —
// the dispatcher does a post-DNS check inside the HTTP client's dialer so
// DNS rebinding cannot smuggle a private IP past registration-time guard.
// Defense-in-depth: validation catches obvious literal-IP attempts loudly at
// configuration time; dispatch catches everything else regardless of what
// the hostname resolves to at call time.
//
// allowPrivate is an opt-in escape for closed networks (e.g., AS and RS in
// the same VPC). Off by default; flip via AppRegistrar.AllowPrivateBCLHosts.
func validateBackchannelLogoutURI(raw string, allowPrivate bool) error {
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%w: backchannel_logout_uri: %v", ErrInvalidClientMetadata, err)
	}
	if !u.IsAbs() || u.Host == "" {
		return fmt.Errorf("%w: backchannel_logout_uri must be an absolute URL with a host", ErrInvalidClientMetadata)
	}
	if u.Fragment != "" || strings.Contains(raw, "#") {
		return fmt.Errorf("%w: backchannel_logout_uri MUST NOT contain a fragment (OIDC BCL §2.2)", ErrInvalidClientMetadata)
	}
	switch u.Scheme {
	case "https":
		// allowed
	case "http":
		// Plain http is only allowed when private hosts are explicitly
		// allowed — closed-network deployments. In any other case http
		// would let an on-path attacker observe revocations for any user.
		if !allowPrivate {
			return fmt.Errorf("%w: backchannel_logout_uri must use https", ErrInvalidClientMetadata)
		}
	default:
		return fmt.Errorf("%w: backchannel_logout_uri scheme %q not allowed", ErrInvalidClientMetadata, u.Scheme)
	}
	host := u.Hostname()
	if ip := net.ParseIP(host); ip != nil && !allowPrivate {
		if isPrivateOrSpecialIP(ip) {
			return fmt.Errorf("%w: backchannel_logout_uri may not resolve to loopback / private / link-local / unspecified / multicast address", ErrInvalidClientMetadata)
		}
	}
	return nil
}

// validateRedirectURIs enforces OAuth 2.1 §3.1.2.1 / RFC 6749 §3.1.2.1
// HTTPS-only redirect URIs with two carve-outs that the spec ecosystem
// permits:
//
//   - RFC 8252 §7.3 native-app loopback: http://127.0.0.1, http://[::1],
//     http://localhost (any port). The port number is unconstrained
//     because native apps bind ephemeral ports; /authorize ignores it
//     when matching (apiauth.RedirectURIMatches).
//   - RFC 8252 §7.1 native-app private-use URI schemes: reverse-DNS
//     scheme like com.example.app:/cb. Detected by the presence of a
//     "." in the scheme — standards-track schemes are alphanumeric only
//     (RFC 7595 §3.8).
//
// Also rejects fragments per RFC 6749 §3.1.2: the redirection URI
// component MUST NOT contain a fragment.
//
// Returns ErrInvalidClientMetadata wrapping the per-URI failure on the
// first invalid entry. An empty list is accepted (DCR §2 permits
// clients that don't use the auth-code flow to omit redirect_uris).
func validateRedirectURIs(uris []string) error {
	for _, raw := range uris {
		if err := validateRedirectURI(raw); err != nil {
			return err
		}
	}
	return nil
}

func validateRedirectURI(raw string) error {
	if raw == "" {
		return fmt.Errorf("%w: redirect_uri must not be empty", ErrInvalidRedirectURI)
	}
	if strings.Contains(raw, "#") {
		return fmt.Errorf("%w: redirect_uri %q MUST NOT contain a fragment (RFC 6749 §3.1.2)", ErrInvalidRedirectURI, raw)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%w: redirect_uri %q is not a valid URL: %v", ErrInvalidRedirectURI, raw, err)
	}
	if !u.IsAbs() {
		return fmt.Errorf("%w: redirect_uri %q must be an absolute URL", ErrInvalidRedirectURI, raw)
	}
	// Userinfo would make the URL say one thing and mean another
	// ("https://good.example@evil.example/"), and RFC 6749 §3.1.2 leaves
	// no room for it.
	if u.User != nil {
		return fmt.Errorf("%w: redirect_uri %q must not contain userinfo", ErrInvalidRedirectURI, raw)
	}
	scheme := strings.ToLower(u.Scheme)
	switch {
	case scheme == "https":
		if u.Hostname() == "" {
			return fmt.Errorf("%w: redirect_uri %q has no host", ErrInvalidRedirectURI, raw)
		}
	case scheme == "http":
		// RFC 8252 §7.3 loopback exemption only.
		if !isLoopbackHost(u.Hostname()) {
			return fmt.Errorf("%w: redirect_uri %q must use https (RFC 8252 §7.3 permits http only for loopback: 127.0.0.1, ::1, localhost)", ErrInvalidRedirectURI, raw)
		}
	case strings.Contains(scheme, "."):
		// RFC 8252 §7.1 native-app private-use URI scheme (reverse-DNS).
	default:
		return fmt.Errorf("%w: redirect_uri %q scheme %q not allowed (use https, http://localhost, or a reverse-DNS private-use scheme per RFC 8252)", ErrInvalidRedirectURI, raw, scheme)
	}
	return nil
}

// isLoopbackHost reports whether host is one of the RFC 8252 §7.3
// loopback literals that http:// redirect URIs are permitted for. IPv6
// loopback can appear as "::1" or "[::1]" depending on whether the
// caller stripped brackets — url.Hostname() strips them.
func isLoopbackHost(host string) bool {
	host = strings.ToLower(host)
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

// supportedAuthMethods are the token_endpoint_auth_method values the
// token endpoint can verify; anything else would register a client that can
// never authenticate.
var supportedAuthMethods = map[string]bool{
	"client_secret_basic": true, "client_secret_post": true, "client_secret_jwt": true,
	"private_key_jwt": true, "none": true,
}

// supportedGrantTypes are the grant_type values the token endpoint serves.
var supportedGrantTypes = map[string]bool{
	"authorization_code": true, "refresh_token": true, "client_credentials": true, "password": true,
	"urn:ietf:params:oauth:grant-type:device_code":    true,
	"urn:ietf:params:oauth:grant-type:jwt-bearer":     true,
	"urn:ietf:params:oauth:grant-type:token-exchange": true,
}

// grantTypeImplicit is the RFC 7591 §2 grant type of the implicit
// response types. The token endpoint never sees it.
const grantTypeImplicit = "implicit"

// implicitResponseTypes are the OIDC Core §3.2 response types a server
// with AllowImplicit accepts. Hybrid types (code id_token, ...) are not
// supported.
var implicitResponseTypes = map[string]bool{"id_token": true, "id_token token": true}

// validateResponseTypes checks md's response_types and returns them, with
// empty meaning ["code"]. Each is "code" or, with allowImplicit, an
// implicit type. They must match grant_types as RFC 7591 §2.1 pairs them:
// an implicit type needs the implicit grant, and a code the client asked
// for needs authorization_code when grant_types is given. The implicit grant itself
// needs allowImplicit and a redirect URI.
func validateResponseTypes(md *DCRRequest, allowImplicit bool) ([]string, error) {
	types := md.ResponseTypes
	if len(types) == 0 {
		types = []string{"code"}
	}
	implicitGrant := slices.Contains(md.GrantTypes, grantTypeImplicit)
	if implicitGrant && !allowImplicit {
		return nil, fmt.Errorf("%w: grant_type implicit is not supported", ErrInvalidClientMetadata)
	}
	for _, t := range types {
		switch {
		case t == "code":
			// Only a response_types the client sent is paired: the
			// default must not refuse a client_credentials-only client.
			if len(md.ResponseTypes) > 0 && len(md.GrantTypes) > 0 && !slices.Contains(md.GrantTypes, "authorization_code") {
				return nil, fmt.Errorf("%w: response_type code needs grant_type authorization_code", ErrInvalidClientMetadata)
			}
		case implicitResponseTypes[t]:
			// The implicit grant it needs is refused without allowImplicit.
			if !implicitGrant {
				return nil, fmt.Errorf("%w: response_type %q needs grant_type implicit", ErrInvalidClientMetadata, t)
			}
		default:
			return nil, fmt.Errorf("%w: response_type %q is not supported", ErrInvalidClientMetadata, t)
		}
	}
	if implicitGrant && len(md.RedirectURIs) == 0 {
		return nil, fmt.Errorf("%w: the implicit grant needs at least one redirect_uri", ErrInvalidRedirectURI)
	}
	return types, nil
}

// effectiveAuthMethod is the method stored and echoed for a registration:
// the requested one, or RFC 7591 §2's default, client_secret_basic, so the
// response and the stored registration always agree.
func effectiveAuthMethod(requested string) string {
	if requested == "" {
		return "client_secret_basic"
	}
	return requested
}

// validateClientMetadata checks the auth method and grant types against
// what this AS supports and against each other (RFC 7591 §2).
func validateClientMetadata(method string, grantTypes, redirectURIs []string) error {
	if !supportedAuthMethods[method] {
		return fmt.Errorf("%w: token_endpoint_auth_method %q is not supported", ErrInvalidClientMetadata, method)
	}
	for _, g := range grantTypes {
		if g == grantTypeImplicit {
			continue // validateResponseTypes checks it, against AllowImplicit
		}
		if !supportedGrantTypes[g] {
			return fmt.Errorf("%w: grant_type %q is not supported", ErrInvalidClientMetadata, g)
		}
		if g == "client_credentials" && method == "none" {
			return fmt.Errorf("%w: a public client (token_endpoint_auth_method none) can't use client_credentials", ErrInvalidClientMetadata)
		}
		if g == "authorization_code" && len(redirectURIs) == 0 {
			return fmt.Errorf("%w: authorization_code needs at least one redirect_uri", ErrInvalidRedirectURI)
		}
	}
	return nil
}

// validateHTTPSMetadataURI checks one URL-valued client metadata field
// (field names it in errors): absolute https with a host, no fragment, and,
// unless allowPrivate, not a loopback or private IP literal. A host name
// that resolves to a private address is caught when the AS dials it, by the
// fetcher's dial-time guard. Empty is valid: the field is optional.
func validateHTTPSMetadataURI(field, raw string, allowPrivate bool) error {
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%w: %s: %v", ErrInvalidClientMetadata, field, err)
	}
	if u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("%w: %s must be an absolute https URL", ErrInvalidClientMetadata, field)
	}
	if u.Fragment != "" || strings.Contains(raw, "#") {
		return fmt.Errorf("%w: %s must not contain a fragment", ErrInvalidClientMetadata, field)
	}
	if ip := net.ParseIP(u.Hostname()); ip != nil && !allowPrivate && isPrivateOrSpecialIP(ip) {
		return fmt.Errorf("%w: %s may not be a loopback / private / link-local address", ErrInvalidClientMetadata, field)
	}
	return nil
}

// validateKeyMetadata checks the key-related metadata for authMethod:
// jwks_uri only for private_key_jwt and never beside jwks (RFC 7591 §2),
// private_key_jwt with one of the two, and token_endpoint_auth_signing_alg
// asymmetric when set.
func validateKeyMetadata(authMethod string, md *DCRRequest, allowPrivate bool) error {
	if md.JWKSURI != "" && authMethod != "private_key_jwt" {
		return fmt.Errorf("%w: jwks_uri is only for token_endpoint_auth_method private_key_jwt", ErrInvalidClientMetadata)
	}
	if md.JWKSURI != "" && md.JWKS != nil {
		return fmt.Errorf("%w: jwks and jwks_uri must not both be present (RFC 7591 §2)", ErrInvalidClientMetadata)
	}
	if err := validateHTTPSMetadataURI("jwks_uri", md.JWKSURI, allowPrivate); err != nil {
		return err
	}
	if alg := md.TokenEndpointAuthSigningAlg; alg != "" && !asymmetricJWSAlgs[alg] {
		return fmt.Errorf("%w: token_endpoint_auth_signing_alg %q must be an asymmetric algorithm", ErrInvalidClientMetadata, alg)
	}
	return nil
}

// validateUserinfoAlg refuses a userinfo_signed_response_alg the
// userinfo endpoint can't sign with.
func (h *AppRegistrar) validateUserinfoAlg(md *DCRRequest) error {
	alg := md.UserinfoSignedResponseAlg
	if alg == "" || slices.Contains(h.UserinfoSigningAlgs, alg) {
		return nil
	}
	return fmt.Errorf("%w: userinfo_signed_response_alg %q is not supported (userinfo_signing_alg_values_supported)", ErrInvalidClientMetadata, alg)
}

// validateAuthorizationResponseAlg refuses an
// authorization_signed_response_alg the AS can't sign JARM responses
// with, `none` included (JARM §3 forbids it).
func (h *AppRegistrar) validateAuthorizationResponseAlg(md *DCRRequest) error {
	alg := md.AuthorizationSignedResponseAlg
	if alg == "" || slices.Contains(h.AuthorizationSigningAlgs, alg) {
		return nil
	}
	return fmt.Errorf("%w: authorization_signed_response_alg %q is not supported (authorization_signing_alg_values_supported)", ErrInvalidClientMetadata, alg)
}

// validateRequestObjectMetadata checks request-object metadata. With
// request objects off it refuses require_signed_request_object, which
// would make every authorization request fail, and drops
// request_object_signing_alg, which RFC 7591 §2 lets a server ignore, so
// clients that always send it still register. With them on it refuses an
// algorithm the AS doesn't verify, `none` and HMAC included.
func (h *AppRegistrar) validateRequestObjectMetadata(md *DCRRequest) error {
	if len(h.RequestObjectSigningAlgs) == 0 {
		if md.RequireSignedRequestObject {
			return fmt.Errorf("%w: require_signed_request_object needs request objects, which this server doesn't accept (request_parameter_supported)", ErrInvalidClientMetadata)
		}
		md.RequestObjectSigningAlg = ""
		return nil
	}
	alg := md.RequestObjectSigningAlg
	if alg == "" || slices.Contains(h.RequestObjectSigningAlgs, alg) {
		return nil
	}
	return fmt.Errorf("%w: request_object_signing_alg %q is not supported (request_object_signing_alg_values_supported)", ErrInvalidClientMetadata, alg)
}

// asymmetricJWSAlgs are the algorithms a private_key_jwt client may pin
// with token_endpoint_auth_signing_alg (RFC 7518 §3.1). Wider than
// utils.IsAsymmetricAlg, which covers only the algorithms oneauth stores
// keys for: a jwks_uri client's keys are never stored.
var asymmetricJWSAlgs = map[string]bool{
	"RS256": true, "RS384": true, "RS512": true,
	"PS256": true, "PS384": true, "PS512": true,
	"ES256": true, "ES384": true, "ES512": true,
	"EdDSA": true,
}

// validateDisplayURIs checks logo_uri, policy_uri and tos_uri. They are
// public pages the user's browser loads, so a private host is refused even
// when allowPrivate is set for fetched URIs.
func validateDisplayURIs(md *DCRRequest) error {
	for field, v := range map[string]string{"logo_uri": md.LogoURI, "policy_uri": md.PolicyURI, "tos_uri": md.TOSURI} {
		if err := validateHTTPSMetadataURI(field, v, false); err != nil {
			return err
		}
	}
	return nil
}

// subjectSector settles md's subject type and the sector a pairwise sub is
// derived from (OIDC Core §8.1, issue 507). A sector_identifier_uri must be
// https, and its document, fetched with fetch, must list every redirect
// URI; the sector is then its host. Without one, a pairwise client's
// redirect URIs must share one host, which is the sector. The URI is
// checked whenever it is sent, for a public client too (Registration §5).
// Every refusal is ErrInvalidClientMetadata.
func subjectSector(ctx context.Context, md *DCRRequest, pairwiseOn bool, fetch func(context.Context, string) ([]string, error)) (subjectType, sector string, err error) {
	switch md.SubjectType {
	case "", "public":
		subjectType = "public"
	case "pairwise":
		if !pairwiseOn {
			return "", "", fmt.Errorf("%w: subject_type pairwise is not supported", ErrInvalidClientMetadata)
		}
		subjectType = "pairwise"
	default:
		return "", "", fmt.Errorf("%w: subject_type %q is not supported", ErrInvalidClientMetadata, md.SubjectType)
	}
	if md.SectorIdentifierURI != "" {
		if err := validateHTTPSMetadataURI("sector_identifier_uri", md.SectorIdentifierURI, true); err != nil {
			return "", "", err
		}
		if fetch == nil {
			return "", "", fmt.Errorf("%w: sector_identifier_uri is not supported", ErrInvalidClientMetadata)
		}
		listed, err := fetch(ctx, md.SectorIdentifierURI)
		if err != nil {
			return "", "", fmt.Errorf("%w: sector_identifier_uri: %v", ErrInvalidClientMetadata, err)
		}
		for _, r := range md.RedirectURIs {
			if !slices.Contains(listed, r) {
				return "", "", fmt.Errorf("%w: redirect_uri %s is not in the sector_identifier_uri document", ErrInvalidClientMetadata, r)
			}
		}
		u, _ := url.Parse(md.SectorIdentifierURI)
		return subjectType, u.Hostname(), nil
	}
	if subjectType != "pairwise" {
		return subjectType, "", nil
	}
	if sector = redirectHost(md.RedirectURIs); sector == "" {
		return "", "", fmt.Errorf("%w: a pairwise client whose redirect URIs span hosts needs a sector_identifier_uri", ErrInvalidClientMetadata)
	}
	return subjectType, sector, nil
}

// keepsSubjectSector refuses an update that would change the client's
// subject type or sector, or, for a pairwise client registered without a
// sector_identifier_uri, move a redirect URI off the sector's host. Each
// would give the client's users new subs. Omitted fields keep their
// registered values.
func keepsSubjectSector(md *DCRRequest, reg *core.AppRegistration) error {
	registered := reg.SubjectType
	if registered == "" {
		registered = "public"
	}
	if md.SubjectType != "" && md.SubjectType != registered {
		return fmt.Errorf("%w: subject_type can't change after registration", ErrInvalidClientMetadata)
	}
	if md.SectorIdentifierURI != "" && md.SectorIdentifierURI != reg.SectorIdentifierURI {
		return fmt.Errorf("%w: sector_identifier_uri can't change after registration", ErrInvalidClientMetadata)
	}
	if registered == "pairwise" && reg.SectorIdentifierURI == "" && redirectHost(md.RedirectURIs) != reg.SectorIdentifier {
		return fmt.Errorf("%w: a pairwise client's redirect URIs must stay on %s", ErrInvalidClientMetadata, reg.SectorIdentifier)
	}
	return nil
}

// redirectHost is the host every URI in uris shares, or "" when they
// don't share one or there are none.
func redirectHost(uris []string) string {
	host := ""
	for _, raw := range uris {
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" || (host != "" && u.Hostname() != host) {
			return ""
		}
		host = u.Hostname()
	}
	return host
}

// isPrivateOrSpecialIP reports whether ip is in any address range that an
// authenticated client should not be able to make the AS POST to. The
// dispatcher's dialer applies the same predicate at connect time.
func isPrivateOrSpecialIP(ip net.IP) bool {
	return ip.IsLoopback() ||
		ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() ||
		ip.IsUnspecified()
}

// AppRegistrar is an embeddable HTTP handler for App registration CRUD.
// Mount it on any admin service's mux to let apps register and obtain signing credentials.
// Create with NewAppRegistrar() (in-memory store) or NewAppRegistrarWithStore.
type AppRegistrar struct {
	// IssuerBaseURL is this server's public base URL. Handler() gives it to
	// the DCR endpoint, which builds registration_client_uri from it (RFC
	// 7592 §3). Empty derives it from a loopback request only, so a
	// deployment reached by any other host must set it.
	IssuerBaseURL string

	// AuthRateLimiter limits requests to the admin and DCR routes per
	// client address, checked before the credential, so an admin key
	// can't be guessed online (CWE-307). Nil disables it.
	AuthRateLimiter core.RateLimiter

	// TrustedProxies are the reverse proxies whose X-Forwarded-For is
	// believed when keying AuthRateLimiter.
	TrustedProxies core.TrustedProxies

	KeyStore keys.KeyStorage
	Auth     AdminAuth

	// RegistrationAuth, when set, also admits POST /apps/dcr (RFC 7591
	// registration) alongside Auth, typically an InitialAccessTokenAuth
	// (RFC 7591 §3). It opens no other route, so holders of a registration
	// token can't list, rotate or delete clients.
	RegistrationAuth AdminAuth

	// KidStore retains old keys during rotation grace periods so that
	// in-flight tokens signed with the previous key remain verifiable.
	// If nil, rotation replaces the key immediately with no grace period.
	// Typed as the KidStorage interface so deployments can plug in a
	// persistent backend (FS/GORM/GAE) without losing in-memory KidStore
	// compatibility (*KidStore satisfies KidStorage).
	KidStore keys.KidStorage

	// DefaultGracePeriod is the default grace period for key rotation
	// when not specified in the request. Defaults to 24h.
	DefaultGracePeriod time.Duration

	// Store persists app registration metadata. It is the source of truth;
	// the apps map below is a hot-path cache hydrated on construction and
	// updated synchronously on every write.
	Store core.AppRegistrationStore

	// AllowPrivateBCLHosts opts in to registering a backchannel_logout_uri
	// whose host resolves (or is literally) loopback / RFC1918 / link-local
	// / unspecified / multicast. Off by default so a client cannot register
	// a URI that, on session revoke, makes the AS POST to internal services
	// on its behalf (classic SSRF). Closed-network deployments where the AS
	// and the RS receivers share a private network can flip this on. When
	// flipped, the dispatcher's HTTP client must also opt in via
	// BCLDispatcher.AllowPrivateHosts or the dial-time guard still blocks.
	AllowPrivateBCLHosts bool

	// AllowPrivateJWKSHosts opts in to a jwks_uri on a loopback or private
	// IP literal, for the same reason and with the same default as
	// AllowPrivateBCLHosts. The fetcher that dials jwks_uri
	// (apiauth.ClientJWKSFetcher) has its own AllowPrivateHosts guard,
	// which must also be on.
	AllowPrivateJWKSHosts bool

	// PairwiseSubjects accepts subject_type pairwise (OIDC Core §8.1).
	// Turn it on only with apiauth.OIDCConfig.PairwiseSalt set, which
	// derives the subs. Off, a pairwise registration is refused.
	PairwiseSubjects bool

	// AllowImplicit accepts the OIDC implicit response types "id_token"
	// and "id_token token" with the "implicit" grant (issue 507). Turn it
	// on only with apiauth.OneAuthConfig.AllowImplicit, which serves them.
	// Off, a client asking for either is refused.
	AllowImplicit bool

	// FetchSectorIdentifier fetches a sector_identifier_uri's JSON array
	// of redirect URIs (OIDC Registration §5). It does the dialing, so it
	// owns the SSRF policy; apiauth.ClientJWKSFetcher.SectorRedirectURIs is
	// the usual one. Nil refuses any registration with a
	// sector_identifier_uri.
	FetchSectorIdentifier func(ctx context.Context, uri string) ([]string, error)

	// UserinfoSigningAlgs are the algorithms the userinfo endpoint signs
	// with, normally just the AS signing key's (apiauth.UserinfoSigner).
	// A registration asking for another userinfo_signed_response_alg is
	// refused, since its client could never verify the response. Empty
	// refuses every userinfo_signed_response_alg.
	UserinfoSigningAlgs []string

	// AuthorizationSigningAlgs are the algorithms JARM authorization
	// responses can be signed with (OneAuth.AuthorizationSigningAlgs). A
	// registration asking for another authorization_signed_response_alg
	// is refused. Empty refuses every one, which is right when JARM is off.
	AuthorizationSigningAlgs []string

	// RequestObjectSigningAlgs are the algorithms the AS verifies request
	// objects with (OneAuth.RequestObjectSigningAlgs). A registration
	// asking for another request_object_signing_alg is refused. Empty
	// refuses that and require_signed_request_object, which is right when
	// request objects (OneAuthConfig.JAR) are off.
	RequestObjectSigningAlgs []string

	mu   sync.RWMutex
	apps map[string]*core.AppRegistration
}

// NewAppRegistrar creates an AppRegistrar backed by an in-memory store.
// Equivalent to NewAppRegistrarWithStore(keyStore, auth, core.NewInMemoryAppStore()).
//
// For deployments that need registrations to survive restart, use
// NewAppRegistrarWithStore with a persistent backend (FSAppStore, GORMAppStore).
func NewAppRegistrar(keyStore keys.KeyStorage, auth AdminAuth) *AppRegistrar {
	return NewAppRegistrarWithStore(keyStore, auth, core.NewInMemoryAppStore())
}

// NewAppRegistrarWithStore creates an AppRegistrar backed by the given store.
// Existing registrations in the store are loaded into the in-memory cache so
// that subsequent reads (RLockApps, GET /apps) reflect the persisted state
// immediately after construction.
//
// If store.ListApps returns an error during hydration, the AppRegistrar is
// returned with an empty cache; subsequent writes proceed normally. (We do
// not panic — a transient store error at startup should not crash the host
// process. The error is intentionally swallowed here since there is no
// caller-visible context to report it through; callers wanting strict
// startup semantics should call store.ListApps themselves first.)
func NewAppRegistrarWithStore(keyStore keys.KeyStorage, auth AdminAuth, store core.AppRegistrationStore) *AppRegistrar {
	r := &AppRegistrar{
		KeyStore: keyStore,
		Auth:     auth,
		Store:    store,
		apps:     make(map[string]*core.AppRegistration),
	}
	if existing, err := store.ListApps(context.Background(), &core.ListAppsRequest{}); err == nil && existing != nil {
		for _, app := range existing.Apps {
			clone := *app
			r.apps[app.ClientID] = &clone
		}
	}
	return r
}

// Register implements ClientRegistrar — RFC 7591 Dynamic Client Registration.
// Generates a client_id, allocates either a symmetric secret or stores the
// caller-supplied JWK public key, issues RFC 7592 §3 management credentials,
// and persists the resulting core.AppRegistration. Returns an error mapped by
// the wrapper:
//
//   - ErrInvalidClientMetadata: private_key_jwt without jwks or jwks_uri,
//     both at once, an invalid JWK, a jwks_uri or display URI that isn't
//     https, or a symmetric token_endpoint_auth_signing_alg → HTTP 400
//   - other errors (KeyStore failures, RNG failures): bubble up → HTTP 500
//
// ctx is currently unused but threaded through for cancellation / deadline
// propagation once stores grow async ops.
func (h *AppRegistrar) Register(ctx context.Context, req *RegisterRequest) (*RegisterResponse, error) {
	if req == nil || req.Metadata == nil {
		return nil, ErrInvalidClientMetadata
	}
	md := req.Metadata

	if err := validateBackchannelLogoutURI(md.BackchannelLogoutURI, h.AllowPrivateBCLHosts); err != nil {
		return nil, err
	}
	if err := validateRedirectURIs(md.RedirectURIs); err != nil {
		return nil, err
	}
	authMethod := effectiveAuthMethod(md.TokenEndpointAuthMethod)
	if err := validateClientMetadata(authMethod, md.GrantTypes, md.RedirectURIs); err != nil {
		return nil, err
	}
	if err := validateKeyMetadata(authMethod, md, h.AllowPrivateJWKSHosts); err != nil {
		return nil, err
	}
	if err := validateDisplayURIs(md); err != nil {
		return nil, err
	}
	if err := h.validateUserinfoAlg(md); err != nil {
		return nil, err
	}
	if err := h.validateAuthorizationResponseAlg(md); err != nil {
		return nil, err
	}
	if err := h.validateRequestObjectMetadata(md); err != nil {
		return nil, err
	}
	subjectType, sector, err := subjectSector(ctx, md, h.PairwiseSubjects, h.FetchSectorIdentifier)
	if err != nil {
		return nil, err
	}
	responseTypes, err := validateResponseTypes(md, h.AllowImplicit)
	if err != nil {
		return nil, err
	}

	// Determine signing algorithm from the requested auth method. Default
	// HS256 (symmetric) when the client doesn't ask for private_key_jwt.
	// A jwks_uri client stores no key. Its SigningAlg is RS256, which marks
	// it asymmetric for code that reads SigningAlg; the algorithm its
	// assertions may use is TokenEndpointAuthSigningAlg and its keys.
	signingAlg := "HS256"
	if md.TokenEndpointAuthMethod == "private_key_jwt" {
		switch {
		case md.JWKSURI != "":
			signingAlg = "RS256"
		case md.JWKS == nil || len(md.JWKS.Keys) == 0:
			return nil, fmt.Errorf("%w: private_key_jwt needs jwks or jwks_uri", ErrInvalidClientMetadata)
		default:
			signingAlg = md.JWKS.Keys[0].Alg
		}
		if signingAlg == "" {
			signingAlg = "RS256"
		}
	}

	clientID, err := generateDCRClientID()
	if err != nil {
		return nil, fmt.Errorf("generate client_id: %w", err)
	}

	// RFC 7592 §3 management credentials — issued at registration time so
	// the client can read / update / delete its own registration via
	// /apps/dcr/{client_id} (#168 / #169 / #170).
	regAccessToken, err := generateRegistrationAccessToken()
	if err != nil {
		return nil, fmt.Errorf("generate registration_access_token: %w", err)
	}
	regClientURI := req.IssuerBaseURL + "/apps/dcr/" + clientID

	resp := &DCRResponse{
		ClientID:                           clientID,
		ClientIDIssuedAt:                   time.Now().Unix(),
		ClientSecretExpiresAt:              0, // never expires
		ClientName:                         md.ClientName,
		ClientURI:                          md.ClientURI,
		RedirectURIs:                       md.RedirectURIs,
		GrantTypes:                         md.GrantTypes,
		TokenEndpointAuthMethod:            authMethod,
		Scope:                              md.Scope,
		AuthorizationDetailsTypes:          md.AuthorizationDetailsTypes,
		RegistrationAccessToken:            regAccessToken,
		RegistrationClientURI:              regClientURI,
		BackchannelLogoutURI:               md.BackchannelLogoutURI,
		BackchannelLogoutSessionRequired:   md.BackchannelLogoutSessionRequired,
		DPoPBoundAccessTokens:              md.DPoPBoundAccessTokens,
		RequirePushedAuthorizationRequests: md.RequirePushedAuthorizationRequests,
		RequireSignedRequestObject:         md.RequireSignedRequestObject,
		RequestObjectSigningAlg:            md.RequestObjectSigningAlg,
		JWKSURI:                            md.JWKSURI,
		TokenEndpointAuthSigningAlg:        md.TokenEndpointAuthSigningAlg,
		LogoURI:                            md.LogoURI,
		PolicyURI:                          md.PolicyURI,
		TOSURI:                             md.TOSURI,
		SubjectType:                        subjectType,
		SectorIdentifierURI:                md.SectorIdentifierURI,
		UserinfoSignedResponseAlg:          md.UserinfoSignedResponseAlg,
		AuthorizationSignedResponseAlg:     md.AuthorizationSignedResponseAlg,
		ResponseTypes:                      responseTypes,
	}

	if md.JWKSURI != "" {
		// Keys are fetched from jwks_uri at authentication time; nothing to
		// store, and no client_secret.
	} else if utils.IsAsymmetricAlg(signingAlg) {
		// Asymmetric: convert JWK → PEM and store.
		jwk := md.JWKS.Keys[0]
		pubKey, _, err := utils.JWKToPublicKey(jwk)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid JWK: %v", ErrInvalidClientMetadata, err)
		}
		pemBytes, err := utils.EncodePublicKeyPEM(pubKey)
		if err != nil {
			return nil, fmt.Errorf("encode public key: %w", err)
		}
		if _, err := h.KeyStore.PutKey(context.Background(), &keys.PutKeyRequest{Record: &keys.KeyRecord{ClientID: clientID, Key: pemBytes, Algorithm: signingAlg}}); err != nil {
			return nil, fmt.Errorf("store key: %w", err)
		}
		// No client_secret in response for asymmetric.
	} else if authMethod != "none" {
		// A public client ("none") has nothing to keep secret, so it gets
		// no secret and no key.
		secret, err := generateDCRSecret()
		if err != nil {
			return nil, fmt.Errorf("generate secret: %w", err)
		}
		if _, err := h.KeyStore.PutKey(context.Background(), &keys.PutKeyRequest{Record: &keys.KeyRecord{ClientID: clientID, Key: []byte(secret), Algorithm: signingAlg}}); err != nil {
			return nil, fmt.Errorf("store key: %w", err)
		}
		resp.ClientSecret = secret
	}

	// Persist registration metadata. ClientDomain mirrors DCRHandler's
	// previous derivation so the wire format stays unchanged.
	domain := md.ClientURI
	if domain == "" {
		domain = md.ClientName
	}
	reg := &core.AppRegistration{
		ClientID:                           clientID,
		ClientDomain:                       domain,
		SigningAlg:                         signingAlg,
		AuthorizationDetailsTypes:          md.AuthorizationDetailsTypes,
		CreatedAt:                          time.Now(),
		ClientName:                         md.ClientName,
		ClientURI:                          md.ClientURI,
		RedirectURIs:                       md.RedirectURIs,
		GrantTypes:                         md.GrantTypes,
		Scope:                              md.Scope,
		TokenEndpointAuthMethod:            authMethod,
		RegistrationAccessToken:            regAccessToken,
		RegistrationClientURI:              regClientURI,
		BackchannelLogoutURI:               md.BackchannelLogoutURI,
		BackchannelLogoutSessionRequired:   md.BackchannelLogoutSessionRequired,
		DPoPBoundAccessTokens:              md.DPoPBoundAccessTokens,
		RequirePushedAuthorizationRequests: md.RequirePushedAuthorizationRequests,
		RequireSignedRequestObject:         md.RequireSignedRequestObject,
		RequestObjectSigningAlg:            md.RequestObjectSigningAlg,
		JWKSURI:                            md.JWKSURI,
		TokenEndpointAuthSigningAlg:        md.TokenEndpointAuthSigningAlg,
		LogoURI:                            md.LogoURI,
		PolicyURI:                          md.PolicyURI,
		TOSURI:                             md.TOSURI,
		SubjectType:                        subjectType,
		SectorIdentifierURI:                md.SectorIdentifierURI,
		UserinfoSignedResponseAlg:          md.UserinfoSignedResponseAlg,
		AuthorizationSignedResponseAlg:     md.AuthorizationSignedResponseAlg,
		SectorIdentifier:                   sector,
		ResponseTypes:                      responseTypes,
	}
	if err := h.SaveRegistration(ctx, reg); err != nil {
		return nil, fmt.Errorf("persist registration: %w", err)
	}

	return &RegisterResponse{Registration: resp}, nil
}

// ListClients implements ClientRegistrar — admin read of every registered
// app. Reads from the in-memory cache hydrated from core.AppRegistrationStore on
// construction. Returned entries are clones; callers cannot mutate the
// cache via this value.
func (h *AppRegistrar) ListClients(ctx context.Context, req *ListClientsRequest) (*ListClientsResponse, error) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	apps := make([]*core.AppRegistration, 0, len(h.apps))
	for _, reg := range h.apps {
		clone := *reg
		clone.RegistrationAccessToken = ""
		apps = append(apps, &clone)
	}
	return &ListClientsResponse{Apps: apps}, nil
}

// GetClient implements ClientRegistrar — admin read of a single registration.
// Returns core.ErrAppNotFound if the client does not exist.
func (h *AppRegistrar) GetClient(ctx context.Context, req *GetClientRequest) (*GetClientResponse, error) {
	if req == nil || req.ClientID == "" {
		return nil, core.ErrAppNotFound
	}
	h.mu.RLock()
	reg, ok := h.apps[req.ClientID]
	h.mu.RUnlock()
	if !ok {
		return nil, core.ErrAppNotFound
	}
	clone := *reg
	clone.RegistrationAccessToken = ""
	return &GetClientResponse{Registration: &clone}, nil
}

// DeleteClient implements ClientRegistrar — admin delete. Removes the
// registration from Store + in-memory cache and invalidates the KeyStore
// entry. Returns core.ErrAppNotFound if the client does not exist.
//
// Distinct from ClientRegistrationManager.DeleteRegistration which
// authenticates via the client's own registration_access_token. This admin
// path is reachable only by AdminAuth-passing callers.
func (h *AppRegistrar) DeleteClient(ctx context.Context, req *DeleteClientRequest) (*DeleteClientResponse, error) {
	if req == nil || req.ClientID == "" {
		return nil, core.ErrAppNotFound
	}
	h.mu.RLock()
	_, ok := h.apps[req.ClientID]
	h.mu.RUnlock()
	if !ok {
		return nil, core.ErrAppNotFound
	}

	// Persist the deletion before invalidating the cache or credentials —
	// same ordering as DeleteRegistration so a store error leaves the
	// registration intact and the call retryable.
	if _, err := h.Store.DeleteApp(ctx, &core.DeleteAppRequest{ClientID: req.ClientID}); err != nil && err != core.ErrAppNotFound {
		return nil, fmt.Errorf("delete registration: %w", err)
	}

	h.mu.Lock()
	delete(h.apps, req.ClientID)
	h.mu.Unlock()

	// KeyStore deletion is best-effort: a stranded key is unreachable
	// once the registration is gone (same rationale as DeleteRegistration).
	_, _ = h.KeyStore.DeleteKey(ctx, &keys.DeleteKeyRequest{ClientID: req.ClientID})

	return &DeleteClientResponse{}, nil
}

// RotateSecret implements ClientRegistrar — rotates the signing key for
// req.ClientID. For symmetric algs a fresh secret is generated and returned.
// For asymmetric algs the caller MUST supply req.PublicKey (PEM); there is
// no server-side keypair generation today.
//
// When KidStore is configured on AppRegistrar, the previous key material is
// retained for req.GracePeriod (defaulting to AppRegistrar.DefaultGracePeriod
// or 24h) so in-flight tokens stay verifiable. The returned PreviousKid /
// GracePeriod fields are populated only when retention actually happened.
//
// Errors:
//   - core.ErrAppNotFound: req.ClientID not registered
//   - ErrPublicKeyRequired: asymmetric alg without PublicKey
//   - ErrInvalidPublicKey: PublicKey fails PEM parse for the registered alg
func (h *AppRegistrar) RotateSecret(ctx context.Context, req *RotateSecretRequest) (*RotateSecretResponse, error) {
	if req == nil || req.ClientID == "" {
		return nil, core.ErrAppNotFound
	}
	h.mu.RLock()
	reg, ok := h.apps[req.ClientID]
	h.mu.RUnlock()
	if !ok {
		return nil, core.ErrAppNotFound
	}

	if req.GracePeriod < 0 || req.GracePeriod > MaxRotationGracePeriod {
		return nil, ErrGracePeriodTooLong
	}
	gracePeriod := req.GracePeriod
	if gracePeriod == 0 {
		gracePeriod = h.DefaultGracePeriod
	}
	if gracePeriod == 0 {
		gracePeriod = 24 * time.Hour
	}

	// Snapshot old key material before overwrite (for grace period retention).
	var oldKey any
	var oldAlg, oldKid string
	if h.KidStore != nil {
		if oldResp, err := h.KeyStore.GetKey(ctx, &keys.GetKeyRequest{ClientID: req.ClientID}); err == nil {
			oldRec := oldResp.Record
			oldKey = oldRec.Key
			oldAlg = oldRec.Algorithm
			oldKid = oldRec.Kid
			if oldKid == "" && oldKey != nil {
				oldKid, _ = utils.ComputeKid(oldKey, oldAlg)
			}
		}
	}

	resp := &RotateSecretResponse{ClientID: req.ClientID}

	if utils.IsAsymmetricAlg(reg.SigningAlg) {
		if req.PublicKey == "" {
			return nil, fmt.Errorf("%w: %s", ErrPublicKeyRequired, reg.SigningAlg)
		}
		if _, err := utils.DecodeVerifyKey([]byte(req.PublicKey), reg.SigningAlg); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidPublicKey, err)
		}
		if _, err := h.KeyStore.PutKey(context.Background(), &keys.PutKeyRequest{Record: &keys.KeyRecord{ClientID: req.ClientID, Key: []byte(req.PublicKey), Algorithm: reg.SigningAlg}}); err != nil {
			return nil, fmt.Errorf("update key: %w", err)
		}
	} else {
		newSecret, err := generateSecret()
		if err != nil {
			return nil, fmt.Errorf("generate secret: %w", err)
		}
		if _, err := h.KeyStore.PutKey(context.Background(), &keys.PutKeyRequest{Record: &keys.KeyRecord{ClientID: req.ClientID, Key: []byte(newSecret), Algorithm: reg.SigningAlg}}); err != nil {
			return nil, fmt.Errorf("update key: %w", err)
		}
		resp.ClientSecret = newSecret
	}

	if h.KidStore != nil && oldKey != nil && oldKid != "" {
		// Surface persistence failures: silently dropping the old kid
		// would advertise a grace period that didn't actually persist,
		// rejecting in-flight tokens. Fail the rotation instead.
		if _, err := h.KidStore.Add(context.Background(), &keys.AddKidRequest{Kid: oldKid, Key: oldKey, Algorithm: oldAlg, ClientID: req.ClientID, ExpiresAt: time.Now().Add(gracePeriod)}); err != nil {
			return nil, fmt.Errorf("retain previous key: %w", err)
		}
		resp.PreviousKid = oldKid
		resp.GracePeriod = gracePeriod
	}

	if newResp, err := h.KeyStore.GetKey(ctx, &keys.GetKeyRequest{ClientID: req.ClientID}); err == nil && newResp.Record.Kid != "" {
		resp.Kid = newResp.Record.Kid
	}
	return resp, nil
}

// SaveRegistration persists the registration to the store and updates the
// in-memory cache. Used by Register, DCRHandler, and (in #157) the
// RFC 7592 management endpoints. If the store write fails, the cache is
// not updated and the error is returned.
func (h *AppRegistrar) SaveRegistration(ctx context.Context, reg *core.AppRegistration) error {
	if _, err := h.Store.SaveApp(ctx, &core.SaveAppRequest{App: reg}); err != nil {
		return err
	}
	h.mu.Lock()
	clone := *reg
	h.apps[reg.ClientID] = &clone
	h.mu.Unlock()
	return nil
}

// GetRegistration implements ClientRegistrationManager. It returns the
// RFC 7591 registration for req.ClientID iff req.AccessToken matches the
// stored registration_access_token. Returns ErrUnauthorized for every
// failure mode — wrong/missing token, unknown client_id, or a registration
// that lacks a management token — so the management endpoint cannot be
// used to probe for valid client_ids.
//
// The returned DCRResponse intentionally omits client_secret. RFC 7592 §3
// permits but does not require echoing the secret on read; re-emitting
// symmetric credentials on every read enlarges the disclosure window if the
// registration access token is ever logged or proxied. Clients that lose
// the secret can rotate via PUT (#169).
//
// ctx is currently unused but threaded through for cancellation / deadline
// propagation once stores grow async ops, and for parity with the rest of
// the manager interface.
func (h *AppRegistrar) GetRegistration(ctx context.Context, req *GetRegistrationRequest) (*GetRegistrationResponse, error) {
	if req == nil || req.ClientID == "" || req.AccessToken == "" {
		return nil, ErrUnauthorized
	}
	getResp, err := h.Store.GetApp(ctx, &core.GetAppRequest{ClientID: req.ClientID})
	if err != nil || getResp == nil || getResp.App == nil {
		return nil, ErrUnauthorized
	}
	reg := getResp.App
	if reg.RegistrationAccessToken == "" {
		return nil, ErrUnauthorized
	}
	if subtle.ConstantTimeCompare([]byte(reg.RegistrationAccessToken), []byte(req.AccessToken)) != 1 {
		return nil, ErrUnauthorized
	}
	return &GetRegistrationResponse{
		Registration: &DCRResponse{
			ClientID:                           reg.ClientID,
			ClientIDIssuedAt:                   reg.CreatedAt.Unix(),
			ClientSecretExpiresAt:              0,
			ClientName:                         reg.ClientName,
			ClientURI:                          reg.ClientURI,
			RedirectURIs:                       reg.RedirectURIs,
			GrantTypes:                         reg.GrantTypes,
			TokenEndpointAuthMethod:            reg.TokenEndpointAuthMethod,
			Scope:                              reg.Scope,
			AuthorizationDetailsTypes:          reg.AuthorizationDetailsTypes,
			RegistrationAccessToken:            reg.RegistrationAccessToken,
			RegistrationClientURI:              reg.RegistrationClientURI,
			BackchannelLogoutURI:               reg.BackchannelLogoutURI,
			BackchannelLogoutSessionRequired:   reg.BackchannelLogoutSessionRequired,
			DPoPBoundAccessTokens:              reg.DPoPBoundAccessTokens,
			RequirePushedAuthorizationRequests: reg.RequirePushedAuthorizationRequests,
			RequireSignedRequestObject:         reg.RequireSignedRequestObject,
			RequestObjectSigningAlg:            reg.RequestObjectSigningAlg,
			JWKSURI:                            reg.JWKSURI,
			TokenEndpointAuthSigningAlg:        reg.TokenEndpointAuthSigningAlg,
			LogoURI:                            reg.LogoURI,
			PolicyURI:                          reg.PolicyURI,
			TOSURI:                             reg.TOSURI,
			SubjectType:                        reg.SubjectType,
			SectorIdentifierURI:                reg.SectorIdentifierURI,
			UserinfoSignedResponseAlg:          reg.UserinfoSignedResponseAlg,
			AuthorizationSignedResponseAlg:     reg.AuthorizationSignedResponseAlg,
			ResponseTypes:                      reg.ResponseTypes,
		},
	}, nil
}

// UpdateRegistration implements ClientRegistrationManager (RFC 7592 §2.2).
// It performs a full replacement of the editable metadata fields and rotates
// the registration_access_token; the new token is returned in the response.
// The old token becomes invalid as soon as SaveRegistration succeeds.
//
// Editable fields (overwritten from req.Metadata on success): ClientName,
// ClientURI, RedirectURIs, GrantTypes, Scope, AuthorizationDetailsTypes,
// ClientDomain (derived from ClientURI / ClientName, mirroring DCRHandler's
// logic).
//
// Locked fields (return ErrInvalidClientMetadata on attempted change):
//   - TokenEndpointAuthMethod — would require re-keying; out of scope for #169.
//
// Locked fields (silently retained):
//   - SigningAlg, ClientID, CreatedAt, RegistrationClientURI, the key material
//     in KeyStore.
//
// req.Metadata is treated as RFC 7591 client metadata; req.Metadata.JWKS is
// currently ignored (auth-method changes are rejected, so the JWKS cannot
// usefully change either).
//
// ctx is currently unused but threaded through for cancellation / deadline
// propagation once stores grow async ops, and for parity with the rest of
// the manager interface.
func (h *AppRegistrar) UpdateRegistration(ctx context.Context, req *UpdateRegistrationRequest) (*UpdateRegistrationResponse, error) {
	if req == nil || req.ClientID == "" || req.AccessToken == "" || req.Metadata == nil {
		return nil, ErrUnauthorized
	}
	getResp, err := h.Store.GetApp(ctx, &core.GetAppRequest{ClientID: req.ClientID})
	if err != nil || getResp == nil || getResp.App == nil {
		return nil, ErrUnauthorized
	}
	reg := getResp.App
	if reg.RegistrationAccessToken == "" {
		return nil, ErrUnauthorized
	}
	if subtle.ConstantTimeCompare([]byte(reg.RegistrationAccessToken), []byte(req.AccessToken)) != 1 {
		return nil, ErrUnauthorized
	}

	// Authenticated — past this point, validation errors return
	// ErrInvalidClientMetadata so the wrapper can map to 400 instead of 401.
	// Auth method changes are out of scope for #169 (would require re-keying).
	md := req.Metadata
	if md.TokenEndpointAuthMethod != "" && md.TokenEndpointAuthMethod != reg.TokenEndpointAuthMethod {
		return nil, ErrInvalidClientMetadata
	}
	if err := validateBackchannelLogoutURI(md.BackchannelLogoutURI, h.AllowPrivateBCLHosts); err != nil {
		return nil, err
	}
	if err := validateRedirectURIs(md.RedirectURIs); err != nil {
		return nil, err
	}
	if err := validateClientMetadata(effectiveAuthMethod(reg.TokenEndpointAuthMethod), md.GrantTypes, md.RedirectURIs); err != nil {
		return nil, err
	}
	if err := validateDisplayURIs(md); err != nil {
		return nil, err
	}
	// A jwks_uri client may move its jwks_uri. Switching between inline
	// keys and jwks_uri would re-key the client, which update doesn't do.
	if (md.JWKSURI != "") != (reg.JWKSURI != "") && md.JWKSURI != "" {
		return nil, fmt.Errorf("%w: jwks_uri can't be added to a client registered with inline keys", ErrInvalidClientMetadata)
	}
	if err := validateHTTPSMetadataURI("jwks_uri", md.JWKSURI, h.AllowPrivateJWKSHosts); err != nil {
		return nil, err
	}
	if err := keepsSubjectSector(md, reg); err != nil {
		return nil, err
	}
	responseTypes, err := validateResponseTypes(md, h.AllowImplicit)
	if err != nil {
		return nil, err
	}
	if err := h.validateUserinfoAlg(md); err != nil {
		return nil, err
	}
	if err := h.validateAuthorizationResponseAlg(md); err != nil {
		return nil, err
	}
	if err := h.validateRequestObjectMetadata(md); err != nil {
		return nil, err
	}
	if reg.SectorIdentifierURI != "" {
		check := *md
		check.SubjectType, check.SectorIdentifierURI = reg.SubjectType, reg.SectorIdentifierURI
		if _, _, err := subjectSector(ctx, &check, true, h.FetchSectorIdentifier); err != nil {
			return nil, err
		}
	}

	newToken, err := generateRegistrationAccessToken()
	if err != nil {
		return nil, err
	}

	// Replace the editable metadata fields. ClientDomain mirrors the derivation
	// in DCRHandler.ServeHTTP so callers see consistent behavior on register
	// and update.
	domain := md.ClientURI
	if domain == "" {
		domain = md.ClientName
	}
	reg.ClientName = md.ClientName
	reg.ClientURI = md.ClientURI
	reg.RedirectURIs = md.RedirectURIs
	reg.GrantTypes = md.GrantTypes
	reg.Scope = md.Scope
	reg.AuthorizationDetailsTypes = md.AuthorizationDetailsTypes
	reg.ClientDomain = domain
	reg.RegistrationAccessToken = newToken
	reg.BackchannelLogoutURI = md.BackchannelLogoutURI
	reg.BackchannelLogoutSessionRequired = md.BackchannelLogoutSessionRequired
	reg.DPoPBoundAccessTokens = md.DPoPBoundAccessTokens
	reg.RequirePushedAuthorizationRequests = md.RequirePushedAuthorizationRequests
	reg.RequireSignedRequestObject = md.RequireSignedRequestObject
	reg.RequestObjectSigningAlg = md.RequestObjectSigningAlg
	if md.JWKSURI != "" {
		reg.JWKSURI = md.JWKSURI
	}
	reg.LogoURI = md.LogoURI
	reg.ResponseTypes = responseTypes
	reg.PolicyURI = md.PolicyURI
	reg.TOSURI = md.TOSURI
	reg.UserinfoSignedResponseAlg = md.UserinfoSignedResponseAlg
	reg.AuthorizationSignedResponseAlg = md.AuthorizationSignedResponseAlg

	if err := h.SaveRegistration(ctx, reg); err != nil {
		return nil, err
	}
	return &UpdateRegistrationResponse{
		Registration: &DCRResponse{
			ClientID:                           reg.ClientID,
			ClientIDIssuedAt:                   reg.CreatedAt.Unix(),
			ClientSecretExpiresAt:              0,
			ClientName:                         reg.ClientName,
			ClientURI:                          reg.ClientURI,
			RedirectURIs:                       reg.RedirectURIs,
			GrantTypes:                         reg.GrantTypes,
			TokenEndpointAuthMethod:            reg.TokenEndpointAuthMethod,
			Scope:                              reg.Scope,
			AuthorizationDetailsTypes:          reg.AuthorizationDetailsTypes,
			RegistrationAccessToken:            reg.RegistrationAccessToken,
			RegistrationClientURI:              reg.RegistrationClientURI,
			BackchannelLogoutURI:               reg.BackchannelLogoutURI,
			BackchannelLogoutSessionRequired:   reg.BackchannelLogoutSessionRequired,
			DPoPBoundAccessTokens:              reg.DPoPBoundAccessTokens,
			RequirePushedAuthorizationRequests: reg.RequirePushedAuthorizationRequests,
			RequireSignedRequestObject:         reg.RequireSignedRequestObject,
			RequestObjectSigningAlg:            reg.RequestObjectSigningAlg,
			JWKSURI:                            reg.JWKSURI,
			TokenEndpointAuthSigningAlg:        reg.TokenEndpointAuthSigningAlg,
			LogoURI:                            reg.LogoURI,
			PolicyURI:                          reg.PolicyURI,
			TOSURI:                             reg.TOSURI,
			SubjectType:                        reg.SubjectType,
			SectorIdentifierURI:                reg.SectorIdentifierURI,
			UserinfoSignedResponseAlg:          reg.UserinfoSignedResponseAlg,
			AuthorizationSignedResponseAlg:     reg.AuthorizationSignedResponseAlg,
			ResponseTypes:                      reg.ResponseTypes,
		},
	}, nil
}

// DeleteRegistration implements ClientRegistrationManager (RFC 7592 §2.3).
// On success it removes the registration from the core.AppRegistrationStore (and
// the in-memory cache), and deletes the client's signing key from KeyStore
// so any tokens already issued under this client_id fail subsequent
// signature-validation — satisfying the spec requirement that "the
// authorization server MUST invalidate" all tokens for a deleted client.
//
// Failure ordering mirrors handleDeleteApp: we persist the deletion in the
// store first; only on success do we drop the cache entry and the KeyStore
// key. If the store write fails we return early without touching the
// in-memory cache or the credentials, so the registration remains
// authoritatively present (deletion can be retried).
//
// ctx is currently unused but threaded through for cancellation / deadline
// propagation once stores grow async ops.
func (h *AppRegistrar) DeleteRegistration(ctx context.Context, req *DeleteRegistrationRequest) (*DeleteRegistrationResponse, error) {
	if req == nil || req.ClientID == "" || req.AccessToken == "" {
		return nil, ErrUnauthorized
	}
	getResp, err := h.Store.GetApp(ctx, &core.GetAppRequest{ClientID: req.ClientID})
	if err != nil || getResp == nil || getResp.App == nil {
		return nil, ErrUnauthorized
	}
	reg := getResp.App
	if reg.RegistrationAccessToken == "" {
		return nil, ErrUnauthorized
	}
	if subtle.ConstantTimeCompare([]byte(reg.RegistrationAccessToken), []byte(req.AccessToken)) != 1 {
		return nil, ErrUnauthorized
	}

	// Persist deletion first. If the store write fails we leave the cache
	// and KeyStore intact so the client retains a known-consistent state
	// and the caller can retry; otherwise we'd leave dangling key material
	// without a registration to bind it.
	if _, err := h.Store.DeleteApp(ctx, &core.DeleteAppRequest{ClientID: req.ClientID}); err != nil && err != core.ErrAppNotFound {
		return nil, err
	}

	h.mu.Lock()
	delete(h.apps, req.ClientID)
	h.mu.Unlock()

	// Invalidate the signing credentials. Errors here are non-fatal — the
	// registration is gone, which is the user-visible deletion contract;
	// a stranded key is at worst an internal cleanup concern (the KeyStore
	// entry is unreachable without an core.AppRegistration to point at it).
	_, _ = h.KeyStore.DeleteKey(ctx, &keys.DeleteKeyRequest{ClientID: req.ClientID})

	return &DeleteRegistrationResponse{}, nil
}

// RLockApps calls fn with a read-locked view of all registered apps.
func (h *AppRegistrar) RLockApps(fn func(map[string]*core.AppRegistration)) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	fn(h.apps)
}

// GetAppRegistration returns a clone of the cached registration for clientID,
// or (nil, false) if no such client is registered. It satisfies the narrow
// AppRegistrationLookup interface defined in apiauth/ so the BCL dispatcher can
// resolve registered receiver URIs without admin/ → apiauth/ → admin/ import
// cycles. Returns a clone so callers cannot mutate the in-memory cache.
func (h *AppRegistrar) GetAppRegistration(ctx context.Context, clientID string) (*core.AppRegistration, bool) {
	if clientID == "" {
		return nil, false
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	reg, ok := h.apps[clientID]
	if !ok || reg == nil {
		return nil, false
	}
	clone := *reg
	return &clone, true
}

// Handler returns an http.Handler for app registration + management endpoints.
// Registration is RFC 7591 DCR only — the legacy proprietary
// `POST /apps/register` was retired under issue 189; all callers go through
// `/apps/dcr` now.
//
//	POST   /apps/dcr              — RFC 7591 Dynamic Client Registration
//	GET    /apps/dcr/{client_id}  — RFC 7592 DCR Management read (issue #168)
//	GET    /apps                  — List all apps
//	GET    /apps/{id}             — Get app metadata
//	DELETE /apps/{id}             — Delete app
//	POST   /apps/{id}/rotate      — Rotate secret/key
//
// Routing precedence note: Go's ServeMux uses longest-prefix matching, so the
// "/apps/dcr/" prefix below wins over the "/apps/" catch-all without further
// fiddling. The exact-match "/apps/dcr" route handles RFC 7591 registration.
func (h *AppRegistrar) Handler() http.Handler {
	dcrAuth := h.Auth
	if h.RegistrationAuth != nil {
		dcrAuth = &eitherAuth{first: h.RegistrationAuth, second: h.Auth}
	}
	dcr := &DCRHandler{
		KeyStore:      h.KeyStore,
		Auth:          dcrAuth,
		Registrar:     h,
		IssuerBaseURL: h.IssuerBaseURL,
		admit:         h.allowAuthAttempt,
	}
	dcrMgmt := &DCRManagementHandler{Manager: h}

	mux := http.NewServeMux()
	mux.Handle("/apps/dcr", http.HandlerFunc(dcr.ServeHTTP))
	mux.Handle("/apps/dcr/", http.HandlerFunc(dcrMgmt.ServeHTTP))
	mux.HandleFunc("/apps/", h.withAuth(h.handleAppByID))
	mux.HandleFunc("/apps", h.withAuth(h.handleListApps))
	return mux
}

// eitherAuth admits a request that either credential admits. A nil second
// is skipped, so a registration token works even without an admin auth.
// The first error wins when both refuse, so a client presenting a wrong
// registration token hears about that one.
type eitherAuth struct {
	first, second AdminAuth
}

func (e *eitherAuth) Authenticate(r *http.Request) error {
	err := e.first.Authenticate(r)
	if err == nil {
		return nil
	}
	if e.second != nil && e.second.Authenticate(r) == nil {
		return nil
	}
	return err
}

func (h *AppRegistrar) withAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !h.allowAuthAttempt(w, r) {
			return
		}
		// No AdminAuth is a misconfiguration, not open access: callers
		// who want the routes open pass NewNoAuth() (CWE-306).
		if h.Auth == nil {
			h.jsonError(w, "unauthorized", "admin authentication is not configured", http.StatusUnauthorized)
			return
		}
		if err := h.Auth.Authenticate(r); err != nil {
			if err == ErrAdminUnauthorized {
				h.jsonError(w, "unauthorized", err.Error(), http.StatusUnauthorized)
			} else {
				h.jsonError(w, "forbidden", err.Error(), http.StatusForbidden)
			}
			return
		}
		next(w, r)
	}
}

// allowAuthAttempt applies AuthRateLimiter before any credential is
// checked, answering 429 when the caller's address is out of budget.
func (h *AppRegistrar) allowAuthAttempt(w http.ResponseWriter, r *http.Request) bool {
	if h.AuthRateLimiter == nil || h.AuthRateLimiter.Allow("admin:"+core.ClientIP(r, h.TrustedProxies)) {
		return true
	}
	w.Header().Set("Retry-After", "60")
	h.jsonError(w, "too_many_requests", "too many requests", http.StatusTooManyRequests)
	return false
}

// maxAdminBody bounds admin and registration request bodies. Client
// metadata and a PEM public key fit in a few KiB.
const maxAdminBody = 64 << 10

// handleListApps is the HTTP wrapper for ClientRegistrar.ListClients.
func (h *AppRegistrar) handleListApps(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		h.jsonError(w, "method_not_allowed", "GET required", http.StatusMethodNotAllowed)
		return
	}
	resp, err := h.ListClients(r.Context(), &ListClientsRequest{})
	if err != nil {
		h.jsonError(w, "server_error", err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	noStore(w)
	json.NewEncoder(w).Encode(map[string]any{"apps": resp.Apps})
}

func (h *AppRegistrar) handleAppByID(w http.ResponseWriter, r *http.Request) {
	// Parse client_id from path: /apps/{client_id} or /apps/{client_id}/rotate
	path := strings.TrimPrefix(r.URL.Path, "/apps/")
	parts := strings.SplitN(path, "/", 2)
	clientID := parts[0]

	if clientID == "" {
		h.jsonError(w, "invalid_request", "Missing client_id", http.StatusBadRequest)
		return
	}

	// Check for /rotate suffix
	if len(parts) == 2 && parts[1] == "rotate" {
		h.handleRotateSecret(w, r, clientID)
		return
	}

	switch r.Method {
	case http.MethodGet:
		h.handleGetApp(w, r, clientID)
	case http.MethodDelete:
		h.handleDeleteApp(w, r, clientID)
	default:
		h.jsonError(w, "method_not_allowed", "GET or DELETE required", http.StatusMethodNotAllowed)
	}
}

// handleGetApp is the HTTP wrapper for ClientRegistrar.GetClient.
func (h *AppRegistrar) handleGetApp(w http.ResponseWriter, r *http.Request, clientID string) {
	resp, err := h.GetClient(r.Context(), &GetClientRequest{ClientID: clientID})
	if err != nil {
		if errors.Is(err, core.ErrAppNotFound) {
			h.jsonError(w, "not_found", "App not found", http.StatusNotFound)
			return
		}
		h.jsonError(w, "server_error", err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	noStore(w)
	json.NewEncoder(w).Encode(resp.Registration)
}

// handleDeleteApp is the HTTP wrapper for ClientRegistrar.DeleteClient.
func (h *AppRegistrar) handleDeleteApp(w http.ResponseWriter, r *http.Request, clientID string) {
	if _, err := h.DeleteClient(r.Context(), &DeleteClientRequest{ClientID: clientID}); err != nil {
		if errors.Is(err, core.ErrAppNotFound) {
			h.jsonError(w, "not_found", "App not found", http.StatusNotFound)
			return
		}
		h.jsonError(w, "server_error", err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"deleted": true, "client_id": clientID})
}

// handleRotateSecret is the HTTP wrapper for ClientRegistrar.RotateSecret.
// Parses the optional public_key + grace_period body, calls the manager,
// and emits the proprietary response shape (which varies by algorithm and
// whether KidStore retained the previous key).
func (h *AppRegistrar) handleRotateSecret(w http.ResponseWriter, r *http.Request, clientID string) {
	if r.Method != http.MethodPost {
		h.jsonError(w, "method_not_allowed", "POST required", http.StatusMethodNotAllowed)
		return
	}

	var body struct {
		PublicKey   string `json:"public_key"`
		GracePeriod string `json:"grace_period"` // e.g. "24h", "1h30m"
	}
	// Body is optional; symmetric rotations may omit it entirely.
	r.Body = http.MaxBytesReader(w, r.Body, maxAdminBody)
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			h.jsonError(w, "invalid_request", "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
	}

	var grace time.Duration
	if body.GracePeriod != "" {
		parsed, err := time.ParseDuration(body.GracePeriod)
		if err != nil {
			h.jsonError(w, "invalid_request", "grace_period is not a duration", http.StatusBadRequest)
			return
		}
		grace = parsed
	}

	resp, err := h.RotateSecret(r.Context(), &RotateSecretRequest{
		ClientID:    clientID,
		PublicKey:   body.PublicKey,
		GracePeriod: grace,
	})
	if err != nil {
		switch {
		case errors.Is(err, core.ErrAppNotFound):
			h.jsonError(w, "not_found", "App not found", http.StatusNotFound)
		case errors.Is(err, ErrPublicKeyRequired), errors.Is(err, ErrInvalidPublicKey), errors.Is(err, ErrGracePeriodTooLong):
			h.jsonError(w, "invalid_request", err.Error(), http.StatusBadRequest)
		default:
			h.jsonError(w, "server_error", err.Error(), http.StatusInternalServerError)
		}
		return
	}

	// Build the proprietary response shape — manager returns a typed
	// struct, but the wire format is a map so empty fields are silently
	// omitted (preserves byte-identical output with the pre-refactor handler).
	out := map[string]any{"client_id": resp.ClientID}
	if resp.ClientSecret != "" {
		out["client_secret"] = resp.ClientSecret
	}
	if resp.Kid != "" {
		out["kid"] = resp.Kid
	}
	if resp.PreviousKid != "" {
		out["previous_kid"] = resp.PreviousKid
		out["grace_period"] = resp.GracePeriod.String()
	}

	w.Header().Set("Content-Type", "application/json")
	noStore(w)
	json.NewEncoder(w).Encode(out)
}

func (h *AppRegistrar) jsonError(w http.ResponseWriter, code, message string, status int) {
	w.Header().Set("Content-Type", "application/json")
	noStore(w)
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{"error": code, "message": message})
}

// generateSecret creates a random 32-byte hex-encoded secret
func generateSecret() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("failed to generate secret: %w", err)
	}
	return hex.EncodeToString(b), nil
}
