package admin

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"strings"

	"github.com/panyam/oneauth/core"
	"github.com/panyam/oneauth/keys"
	"github.com/panyam/oneauth/utils"
)

// DCRHandler implements OAuth 2.0 Dynamic Client Registration (RFC 7591)
// as a conformance wrapper around AppRegistrar. It accepts standard DCR
// request format and maps to/from the internal AppRegistrar model.
//
// Automatically mounted by AppRegistrar.Handler() at POST /apps/dcr.
// Existing /apps/* endpoints continue working unchanged.
//
// On successful registration the response includes a registration access
// token + management URI (RFC 7592 §3) which the client uses to read,
// update, or delete its own registration via /apps/dcr/{client_id}.
//
// See: https://www.rfc-editor.org/rfc/rfc7591
// See: https://www.rfc-editor.org/rfc/rfc7592
type DCRHandler struct {
	// KeyStore stores client credentials (same KeyStore as AppRegistrar).
	KeyStore keys.KeyStorage

	// Auth authenticates the caller with whatever AdminAuth it is (the
	// X-Admin-Key header for APIKeyAuth). Nil refuses every registration;
	// pass NewNoAuth() for open registration.
	Auth AdminAuth

	// admit is AppRegistrar's per-address limiter, when built by Handler().
	admit func(http.ResponseWriter, *http.Request) bool

	// Registrar is the underlying AppRegistrar for metadata storage.
	// If nil, client metadata is not persisted (only KeyStore is used).
	Registrar *AppRegistrar

	// IssuerBaseURL is the public base URL used to construct
	// registration_client_uri values returned in DCR responses
	// (e.g. "https://auth.example.com"). When empty, the URI is
	// built from the incoming request's scheme + Host header — fine
	// for tests but unreliable behind proxies, so production
	// deployments should set this explicitly.
	IssuerBaseURL string
}

// DCRRequest is the RFC 7591 client registration request, also reused as the
// RFC 7592 §2.2 update request body.
//
// On RFC 7591 registration the ClientID field is unused — the server assigns
// the value. On RFC 7592 PUT the client MUST include its existing client_id;
// the HTTP wrapper validates that it matches the URL path before invoking
// ClientRegistrationManager.UpdateRegistration.
//
// See: https://www.rfc-editor.org/rfc/rfc7591#section-2
// See: https://www.rfc-editor.org/rfc/rfc7592#section-2.2
type DCRRequest struct {
	// ClientID is required for PUT (RFC 7592 §2.2), ignored for register.
	ClientID string `json:"client_id,omitempty"`

	// Client metadata
	ClientName   string   `json:"client_name,omitempty"`
	ClientURI    string   `json:"client_uri,omitempty"`
	RedirectURIs []string `json:"redirect_uris,omitempty"`
	GrantTypes   []string `json:"grant_types,omitempty"`
	Scope        string   `json:"scope,omitempty"`

	// Authentication method
	TokenEndpointAuthMethod string `json:"token_endpoint_auth_method,omitempty"`

	// RFC 9396 — authorization details types this client intends to use
	AuthorizationDetailsTypes []string `json:"authorization_details_types,omitempty"`

	// Keys — for asymmetric auth methods (private_key_jwt). A client sends
	// either jwks (inline) or jwks_uri (fetched when it authenticates), never
	// both (RFC 7591 §2).
	JWKS    *utils.JWKSet `json:"jwks,omitempty"`
	JWKSURI string        `json:"jwks_uri,omitempty"`
	// TokenEndpointAuthSigningAlg pins the algorithm of a private_key_jwt
	// client's assertions (OIDC Registration §2). Asymmetric algorithms only.
	TokenEndpointAuthSigningAlg string `json:"token_endpoint_auth_signing_alg,omitempty"`

	// OIDC Registration §2 display metadata, shown on the consent page.
	// Absolute https URLs only.
	LogoURI   string `json:"logo_uri,omitempty"`
	PolicyURI string `json:"policy_uri,omitempty"`
	TOSURI    string `json:"tos_uri,omitempty"`

	// OIDC Core §8 subject identifier type, "public" (the default) or
	// "pairwise", and the OIDC Registration §2 sector_identifier_uri: an
	// https URL whose JSON array lists every redirect URI of the client.
	SubjectType         string `json:"subject_type,omitempty"`
	SectorIdentifierURI string `json:"sector_identifier_uri,omitempty"`

	// UserinfoSignedResponseAlg asks for userinfo as a JWT signed with
	// this algorithm (OIDC Registration §2). It must be one of
	// AppRegistrar.UserinfoSigningAlgs. Empty gets plain JSON.
	UserinfoSignedResponseAlg string `json:"userinfo_signed_response_alg,omitempty"`

	// AuthorizationSignedResponseAlg picks the algorithm for this client's
	// signed (JARM) authorization responses (JARM §3). It must be one of
	// AppRegistrar.AuthorizationSigningAlgs, so `none` is refused. Empty
	// uses the AS default.
	AuthorizationSignedResponseAlg string `json:"authorization_signed_response_alg,omitempty"`

	// ResponseTypes are the RFC 7591 §2 response_type values the client
	// will use. Empty means ["code"]. "id_token" and "id_token token" need
	// AppRegistrar.AllowImplicit and the "implicit" grant type.
	ResponseTypes []string `json:"response_types,omitempty"`

	// OIDC Back-Channel Logout 1.0 §3.1 — clients advertise a logout receiver.
	// Empty disables BCL dispatch for this client.
	BackchannelLogoutURI             string `json:"backchannel_logout_uri,omitempty"`
	BackchannelLogoutSessionRequired bool   `json:"backchannel_logout_session_required,omitempty"`

	// RFC 9449 §5.2: true asks the AS to refuse this client's token
	// requests that carry no DPoP proof. Absent means false.
	DPoPBoundAccessTokens bool `json:"dpop_bound_access_tokens,omitempty"`

	// RFC 9126 §6: true asks the AS to refuse this client's authorization
	// requests that don't come through PAR.
	RequirePushedAuthorizationRequests bool `json:"require_pushed_authorization_requests,omitempty"`

	// RFC 9101 §10.5: true asks the AS to refuse this client's
	// authorization requests that don't come as a signed request object.
	RequireSignedRequestObject bool `json:"require_signed_request_object,omitempty"`

	// OIDC Registration §2: the one algorithm this client signs its
	// request objects with. It must be one of
	// AppRegistrar.RequestObjectSigningAlgs. Empty accepts any of them.
	RequestObjectSigningAlg string `json:"request_object_signing_alg,omitempty"`
}

// DCRResponse is the RFC 7591 client registration response, extended with the
// RFC 7592 §3 management credentials (registration_access_token +
// registration_client_uri) so that registered clients can subsequently call
// /apps/dcr/{client_id} to read, update, or delete their own registration.
// See: https://www.rfc-editor.org/rfc/rfc7591#section-3.2.1
// See: https://www.rfc-editor.org/rfc/rfc7592#section-3
type DCRResponse struct {
	ClientID                  string   `json:"client_id"`
	ClientSecret              string   `json:"client_secret,omitempty"`
	ClientIDIssuedAt          int64    `json:"client_id_issued_at"`
	ClientSecretExpiresAt     int64    `json:"client_secret_expires_at"`
	ClientName                string   `json:"client_name,omitempty"`
	ClientURI                 string   `json:"client_uri,omitempty"`
	RedirectURIs              []string `json:"redirect_uris,omitempty"`
	GrantTypes                []string `json:"grant_types,omitempty"`
	TokenEndpointAuthMethod   string   `json:"token_endpoint_auth_method,omitempty"`
	Scope                     string   `json:"scope,omitempty"`
	AuthorizationDetailsTypes []string `json:"authorization_details_types,omitempty"` // RFC 9396

	// RFC 7592 §3 — management credentials.
	RegistrationAccessToken string `json:"registration_access_token,omitempty"`
	RegistrationClientURI   string `json:"registration_client_uri,omitempty"`

	// OIDC Back-Channel Logout 1.0 §3.1 — echo of the registered receiver
	// metadata so clients can confirm what the AS persisted.
	BackchannelLogoutURI             string `json:"backchannel_logout_uri,omitempty"`
	BackchannelLogoutSessionRequired bool   `json:"backchannel_logout_session_required,omitempty"`

	// RFC 9449 §5.2 echo, so the client can confirm the AS will hold it
	// to DPoP.
	DPoPBoundAccessTokens bool `json:"dpop_bound_access_tokens,omitempty"`

	// RFC 9126 §6: true asks the AS to refuse this client's authorization
	// requests that don't come through PAR.
	RequirePushedAuthorizationRequests bool `json:"require_pushed_authorization_requests,omitempty"`

	// RFC 9101 §10.5: true asks the AS to refuse this client's
	// authorization requests that don't come as a signed request object.
	RequireSignedRequestObject bool `json:"require_signed_request_object,omitempty"`

	// OIDC Registration §2: the one algorithm this client signs its
	// request objects with. It must be one of
	// AppRegistrar.RequestObjectSigningAlgs. Empty accepts any of them.
	RequestObjectSigningAlg string `json:"request_object_signing_alg,omitempty"`

	// OIDC Registration §2 metadata, echoed as stored (issue 507).
	JWKSURI                        string   `json:"jwks_uri,omitempty"`
	TokenEndpointAuthSigningAlg    string   `json:"token_endpoint_auth_signing_alg,omitempty"`
	LogoURI                        string   `json:"logo_uri,omitempty"`
	PolicyURI                      string   `json:"policy_uri,omitempty"`
	TOSURI                         string   `json:"tos_uri,omitempty"`
	SubjectType                    string   `json:"subject_type,omitempty"`
	SectorIdentifierURI            string   `json:"sector_identifier_uri,omitempty"`
	ResponseTypes                  []string `json:"response_types,omitempty"`
	UserinfoSignedResponseAlg      string   `json:"userinfo_signed_response_alg,omitempty"`
	AuthorizationSignedResponseAlg string   `json:"authorization_signed_response_alg,omitempty"`
}

// ServeHTTP is the HTTP wrapper for ClientRegistrar.Register (RFC 7591 DCR).
// All protocol logic lives behind the interface; this method just parses,
// authenticates, calls the manager, and formats the response. See #172 for
// the convention this follows (the same shape used by ClientRegistrationManager
// in #168 / #169 / #170).
func (h *DCRHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if h.admit != nil && !h.admit(w, r) {
		return
	}
	if h.Auth == nil {
		h.jsonError(w, "invalid_token", "registration authentication is not configured", http.StatusUnauthorized)
		return
	}
	if err := h.Auth.Authenticate(r); err != nil {
		h.jsonError(w, "invalid_token", "Authentication required", http.StatusUnauthorized)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxAdminBody)

	var body DCRRequest
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			h.jsonError(w, "invalid_client_metadata", "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		h.jsonError(w, "invalid_client_metadata", "Invalid JSON body", http.StatusBadRequest)
		return
	}
	// IssuerBaseURL falls back to the inbound request's scheme + host when
	// no explicit value is configured on the handler — matches pre-refactor
	// behavior (see DCRHandler.buildRegistrationClientURI).
	issuerBase, ok := h.issuerBase(r)
	if !ok {
		log.Printf("DCR: refusing to build registration_client_uri from Host %q; set AppRegistrar.IssuerBaseURL (DCRHandler.IssuerBaseURL) to the public URL", r.Host)
		h.jsonError(w, "server_error", "registration endpoint has no configured base URL", http.StatusInternalServerError)
		return
	}

	if h.Registrar == nil {
		// Defensive — Handler() always wires a registrar. A nil here would
		// be a programming error and the manager has no place to store
		// registration metadata.
		h.jsonError(w, "server_error", "Registrar not configured", http.StatusInternalServerError)
		return
	}
	resp, err := h.Registrar.Register(r.Context(), &RegisterRequest{
		Metadata:      &body,
		IssuerBaseURL: issuerBase,
	})
	if err != nil {
		if errors.Is(err, ErrInvalidRedirectURI) {
			h.jsonError(w, "invalid_redirect_uri", err.Error(), http.StatusBadRequest)
			return
		}
		if errors.Is(err, ErrInvalidClientMetadata) {
			h.jsonError(w, "invalid_client_metadata", err.Error(), http.StatusBadRequest)
			return
		}
		// The detail goes to the log, not the client (CWE-209).
		log.Printf("DCR register: %v", err)
		h.jsonError(w, "server_error", "internal server error", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	noStore(w)
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(resp.Registration)
}

func (h *DCRHandler) jsonError(w http.ResponseWriter, errCode, description string, status int) {
	w.Header().Set("Content-Type", "application/json")
	noStore(w)
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{
		"error":             errCode,
		"error_description": core.OAuthErrorDescription(description),
	})
}

func generateDCRClientID() (string, error) {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("failed to generate client ID: %w", err)
	}
	return "app_" + hex.EncodeToString(b), nil
}

func generateDCRSecret() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("failed to generate secret: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// generateRegistrationAccessToken returns a 32-byte (256-bit) hex-encoded random
// token used as the RFC 7592 management credential for a DCR-registered client.
// The token is stored on core.AppRegistration.RegistrationAccessToken and validated
// on every /apps/dcr/{client_id} request via DCRManagementHandler.
func generateRegistrationAccessToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("failed to generate registration access token: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// issuerBase returns the base URL for registration_client_uri. The
// configured IssuerBaseURL is used when set. Without one, the request's own
// scheme and Host are trusted only for a loopback host, which is local
// development; a Host header is client-supplied, and building a management
// URI from it would hand clients an attacker's URL (CWE-644).
func (h *DCRHandler) issuerBase(r *http.Request) (string, bool) {
	if h.IssuerBaseURL != "" {
		return strings.TrimRight(h.IssuerBaseURL, "/"), true
	}
	host := r.Host
	if hostname, _, err := net.SplitHostPort(host); err == nil {
		host = hostname
	}
	host = strings.Trim(host, "[]")
	if host != "localhost" {
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			return "", false
		}
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + r.Host, true
}
