package apiauth

import (
	"encoding/json"
	"fmt"
	"net/http"
)

// ASServerMetadata describes an OAuth 2.0 Authorization Server per RFC 8414
// and OpenID Connect Discovery 1.0 §4. RFC 8414 §3 mandates this metadata
// be served at /.well-known/oauth-authorization-server; OIDC Discovery
// places the same document at /.well-known/openid-configuration. Use
// MountASMetadata to register both paths in one call.
//
// This is metadata-only — serving this does NOT make the server a full OIDC
// provider. It simply advertises what endpoints exist (token, JWKS,
// introspection, etc.) so standard client libraries can discover them.
//
// See: https://www.rfc-editor.org/rfc/rfc8414#section-2
type ASServerMetadata struct {
	// Required
	Issuer        string `json:"issuer"`
	TokenEndpoint string `json:"token_endpoint"`

	// Recommended
	JWKSURI string `json:"jwks_uri,omitempty"`

	// Optional endpoints
	AuthorizationEndpoint       string `json:"authorization_endpoint,omitempty"`
	IntrospectionEndpoint       string `json:"introspection_endpoint,omitempty"`
	RevocationEndpoint          string `json:"revocation_endpoint,omitempty"`
	RegistrationEndpoint        string `json:"registration_endpoint,omitempty"`
	UserinfoEndpoint            string `json:"userinfo_endpoint,omitempty"`
	DeviceAuthorizationEndpoint string `json:"device_authorization_endpoint,omitempty"` // RFC 8628 §4

	// Supported features
	AuthorizationDetailsTypesSupported []string `json:"authorization_details_types_supported,omitempty"` // RFC 9396
	ScopesSupported                    []string `json:"scopes_supported,omitempty"`

	// ClaimsSupported lists the claim names this AS may include in
	// issued tokens (and, once a userinfo endpoint exists, the userinfo
	// response). OIDC Discovery 1.0 §3 declares this RECOMMENDED; the
	// OpenID Foundation conformance suite emits a warning when the list
	// is absent. Advertise only claims the AS actually emits — listing
	// claims the AS does not produce misleads relying parties.
	//
	// See: OpenID Connect Discovery 1.0 §3
	ClaimsSupported []string `json:"claims_supported,omitempty"`

	// ClaimsParameterSupported advertises the OIDC Core §5.5 `claims`
	// request parameter (OIDC Discovery §3). MountAuthorize always parses
	// it, so set this whenever OIDC is on.
	ClaimsParameterSupported bool `json:"claims_parameter_supported,omitempty"`

	ResponseTypesSupported []string `json:"response_types_supported,omitempty"`
	// ResponseModesSupported lists the `response_mode` values /authorize
	// accepts (OIDC Discovery §3). MountAuthorize accepts query and
	// form_post, plus fragment when it serves the implicit types, plus the
	// JARM modes with OneAuthConfig.JARM;
	// AuthorizationHandler.ResponseModesSupported returns that list.
	// Empty means the RFC 8414 default of query and fragment, which
	// would hide form_post from clients.
	ResponseModesSupported   []string `json:"response_modes_supported,omitempty"`
	GrantTypesSupported      []string `json:"grant_types_supported,omitempty"`
	TokenEndpointAuthMethods []string `json:"token_endpoint_auth_methods_supported,omitempty"`

	// TokenEndpointAuthSigningAlgValuesSupported lists the JWT alg
	// values the AS accepts on a private_key_jwt or client_secret_jwt
	// `client_assertion`. Per OIDC Discovery 1.0 §3 / RFC 8414 §2 this
	// list is REQUIRED whenever TokenEndpointAuthMethods includes
	// "private_key_jwt" or "client_secret_jwt"; "none" MUST NOT appear.
	// Typical values: "RS256", "ES256" (private_key_jwt); "HS256",
	// "HS384", "HS512" (client_secret_jwt).
	TokenEndpointAuthSigningAlgValuesSupported []string `json:"token_endpoint_auth_signing_alg_values_supported,omitempty"`

	// PushedAuthorizationRequestEndpoint is the URL of the RFC 9126 PAR
	// endpoint. Its presence is how a client discovers that pushing is
	// available, so advertise it only where /par is actually mounted.
	//
	// See: https://www.rfc-editor.org/rfc/rfc9126#section-5
	PushedAuthorizationRequestEndpoint string `json:"pushed_authorization_request_endpoint,omitempty"`

	// RequirePushedAuthorizationRequests advertises that this AS accepts
	// authorization requests only through the PAR endpoint (RFC 9126 §5).
	// Pointer semantics separate absence (omitted, which the RFC reads as
	// false) from an explicit false. Set it true only alongside
	// AuthorizeMountConfig.RequirePushedRequests, which is what enforces
	// it; advertising a policy nothing enforces tells clients they are
	// constrained when they are not.
	RequirePushedAuthorizationRequests *bool `json:"require_pushed_authorization_requests,omitempty"`

	// DPoPSigningAlgValuesSupported lists the JWT alg values the AS
	// accepts on a DPoP proof (RFC 9449 §5.1). Its presence is how a
	// client discovers that DPoP is available at all, so advertise it
	// only when a DPoPProofValidator is wired — a client that sees the
	// field will send proofs, and an AS that ignores them hands back
	// bearer tokens the client then presents incorrectly. Fill it from
	// OneAuth.DPoP.SigningAlgValuesSupported().
	//
	// See: https://www.rfc-editor.org/rfc/rfc9449#section-5.1
	DPoPSigningAlgValuesSupported []string `json:"dpop_signing_alg_values_supported,omitempty"`

	CodeChallengeMethodsSupported []string `json:"code_challenge_methods_supported,omitempty"`
	SubjectTypesSupported         []string `json:"subject_types_supported,omitempty"`

	// ClientIDMetadataDocumentSupported says the AS accepts an https URL
	// as a client_id and fetches the client's metadata from it
	// (draft-ietf-oauth-client-id-metadata-document-03 §8, issue 532). Set
	// it with OneAuthConfig.ClientIDMetadataDocuments. MCP clients check it
	// before they use a URL client_id.
	ClientIDMetadataDocumentSupported bool `json:"client_id_metadata_document_supported,omitempty"`

	// IDTokenSigningAlgValuesSupported lists the algorithms ID tokens are
	// signed with (OIDC Discovery §3, REQUIRED for an OpenID Provider).
	// Set it to the AS signing alg when OneAuthConfig.OIDC is on.
	IDTokenSigningAlgValuesSupported []string `json:"id_token_signing_alg_values_supported,omitempty"`

	// UserinfoSigningAlgValuesSupported lists the algorithms the userinfo
	// endpoint signs with for a client registered with
	// userinfo_signed_response_alg (OIDC Discovery §3). Set it to
	// OneAuth.UserinfoSigningAlgs().
	UserinfoSigningAlgValuesSupported []string `json:"userinfo_signing_alg_values_supported,omitempty"`

	// AuthorizationSigningAlgValuesSupported lists the algorithms signed
	// (JARM) authorization responses use (JARM §4). Set it to
	// OneAuth.AuthorizationSigningAlgs() when OneAuthConfig.JARM is on.
	//
	// See: https://openid.net/specs/oauth-v2-jarm.html#section-4
	AuthorizationSigningAlgValuesSupported []string `json:"authorization_signing_alg_values_supported,omitempty"`

	// RequestParameterSupported advertises that the AS accepts request
	// objects in the `request` parameter (OIDC Discovery §3; absent means
	// false). Set it when OneAuthConfig.JAR is on.
	RequestParameterSupported *bool `json:"request_parameter_supported,omitempty"`

	// RequestObjectSigningAlgValuesSupported lists the algorithms request
	// objects may be signed with. Set it to
	// OneAuth.RequestObjectSigningAlgs().
	//
	// See: https://www.rfc-editor.org/rfc/rfc9101#section-10.5
	RequestObjectSigningAlgValuesSupported []string `json:"request_object_signing_alg_values_supported,omitempty"`

	// RequireSignedRequestObject advertises that every authorization
	// request must come as a request object (RFC 9101 §10.5). Set it from
	// JARConfig.RequireSignedRequestObject.
	RequireSignedRequestObject *bool `json:"require_signed_request_object,omitempty"`

	// ACRValuesSupported lists the authentication context classes the AS
	// can report in an ID token's `acr` (OIDC Discovery §3). Advertise
	// only the values AuthorizeMountConfig.AuthContextFromRequest returns.
	ACRValuesSupported []string `json:"acr_values_supported,omitempty"`

	// AuthorizationResponseIssParameterSupported advertises RFC 9207
	// support — when true, the AS includes an `iss` query parameter on
	// every authorization response (both successful redirects with `code`
	// and error redirects). Pointer semantics distinguish absence (omit
	// from JSON) from explicit `false` (advertised as not supported).
	//
	// RFC 9207 §3:
	//   https://www.rfc-editor.org/rfc/rfc9207#section-3
	//
	// Setting this true on an AS that does NOT actually emit `iss` in
	// authorization responses is a spec violation — clients keying off
	// the advertisement will fail to validate.
	AuthorizationResponseIssParameterSupported *bool `json:"authorization_response_iss_parameter_supported,omitempty"`

	// BackchannelLogoutSupported advertises OIDC Back-Channel Logout 1.0 §3.1
	// — when true, the AS sends a signed logout_token to a client's registered
	// backchannel_logout_uri at session-revoke time. Pointer semantics: nil
	// omits the field; an explicit `false` advertises non-support to clients.
	// Set this true only when a BCLDispatcher is actually wired; otherwise
	// clients that key off the advertisement will silently miss logouts.
	BackchannelLogoutSupported *bool `json:"backchannel_logout_supported,omitempty"`

	// BackchannelLogoutSessionSupported advertises OIDC BCL 1.0 §3.1 — when
	// true, logout_tokens issued by this AS include a `sid` claim that the
	// receiver can use to revoke a single OIDC session rather than every
	// session for the subject. Pointer semantics match
	// BackchannelLogoutSupported.
	BackchannelLogoutSessionSupported *bool `json:"backchannel_logout_session_supported,omitempty"`

	// CacheMaxAge controls the Cache-Control max-age in seconds.
	// Defaults to 3600 (1 hour). Not serialized to JSON.
	CacheMaxAge int `json:"-"`
}

// NewASMetadataHandler returns an http.Handler that serves Authorization
// Server metadata JSON. The handler is path-agnostic — register it at
// whichever well-known path you need, or use MountASMetadata to register
// at both required paths at once.
//
// The handler:
//   - Responds to GET only (405 for other methods)
//   - Sets Content-Type: application/json
//   - Sets Cache-Control: public, max-age=<CacheMaxAge>
//   - Pre-serializes the response (metadata is static)
func NewASMetadataHandler(meta *ASServerMetadata) http.Handler {
	maxAge := meta.CacheMaxAge
	if maxAge == 0 {
		maxAge = 3600
	}

	body, err := json.Marshal(meta)
	if err != nil {
		panic(fmt.Sprintf("apiauth: failed to marshal ASServerMetadata: %v", err))
	}

	cacheHeader := fmt.Sprintf("public, max-age=%d", maxAge)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", cacheHeader)
		w.Write(body)
	})
}

// MountASMetadata registers AS metadata at both well-known paths required
// by the OAuth/OIDC ecosystem:
//
//   - /.well-known/oauth-authorization-server (RFC 8414 §3, MUST)
//   - /.well-known/openid-configuration       (OIDC Discovery 1.0 §4)
//
// Both paths serve the same handler, so the documents are byte-identical.
// OAuth-only clients (which know about RFC 8414 but not OIDC Discovery)
// and OIDC clients (which look up openid-configuration) can both
// auto-discover the AS without falling back.
//
// Callers that want only one path can register NewASMetadataHandler
// directly. This helper is the recommended default.
//
// See:
//   - RFC 8414 §3 (https://www.rfc-editor.org/rfc/rfc8414#section-3)
//   - OIDC Discovery 1.0 §4
func MountASMetadata(mux *http.ServeMux, meta *ASServerMetadata) {
	h := NewASMetadataHandler(meta)
	mux.Handle("GET /.well-known/oauth-authorization-server", h)
	mux.Handle("GET /.well-known/openid-configuration", h)
}
