package client

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
)

// Method-shape convention (issue 169): every transport-agnostic SDK call
// follows MethodName(ctx context.Context, req *XRequest) (*XResponse, error).
// Two-arg / two-return signatures map cleanly to gRPC stub generation should
// we ever need it. Helpers that only make HTTP calls (RegisterClient — the
// pre-convention shape) are kept as-is for now; converting them lives under
// issue 175.

// ClientRegistrationRequest is the payload for RFC 7591 Dynamic Client
// Registration and the RFC 7592 §2.2 update body. This represents a client
// requesting registration (or replacing its registration) at an authorization
// server's endpoint.
//
// On register the ClientID field is unused (the server assigns the value).
// On update the ClientID MUST equal the client's existing identifier — the
// server returns 400 otherwise. UpdateRegistration auto-fills it for callers.
//
// See: https://www.rfc-editor.org/rfc/rfc7591#section-2
// See: https://www.rfc-editor.org/rfc/rfc7592#section-2.2
type ClientRegistrationRequest struct {
	ClientID                string   `json:"client_id,omitempty"`
	ClientName              string   `json:"client_name"`
	ClientURI               string   `json:"client_uri,omitempty"`
	RedirectURIs            []string `json:"redirect_uris"`
	GrantTypes              []string `json:"grant_types,omitempty"`
	ResponseTypes           []string `json:"response_types,omitempty"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method,omitempty"`
	Scope                   string   `json:"scope,omitempty"`
	// ApplicationType identifies the client class per OpenID Connect Dynamic
	// Client Registration 1.0 §2: "native" for installed/CLI/SDK clients,
	// "web" for web-server-hosted clients. omitempty so existing callers stay
	// wire-compatible; consumers whose spec requires it (e.g. MCP per SEP-837)
	// set it explicitly.
	ApplicationType string `json:"application_type,omitempty"`
	// DPoPBoundAccessTokens asks the AS to always issue this client
	// DPoP-bound access tokens and to refuse its token requests that
	// carry no proof (RFC 9449 §5.2).
	DPoPBoundAccessTokens bool `json:"dpop_bound_access_tokens,omitempty"`

	// RequirePushedAuthorizationRequests asks the AS to accept this
	// client's authorization requests only through PAR (RFC 9126 §6).
	RequirePushedAuthorizationRequests bool `json:"require_pushed_authorization_requests,omitempty"`

	// RequireSignedRequestObject asks the AS to accept this client's
	// authorization requests only as signed request objects (RFC 9101
	// §10.5).
	RequireSignedRequestObject bool `json:"require_signed_request_object,omitempty"`

	// RequestObjectSigningAlg pins the algorithm this client signs its
	// request objects with (OIDC Registration §2). It must be one of the
	// AS's request_object_signing_alg_values_supported.
	RequestObjectSigningAlg string `json:"request_object_signing_alg,omitempty"`

	// AuthorizationSignedResponseAlg picks the algorithm the AS signs this
	// client's JARM authorization responses with (JARM §3). It must be one
	// of the AS's authorization_signing_alg_values_supported. Empty takes
	// the AS default. It doesn't turn JARM on; BrowserLoginRequest.ResponseMode does.
	AuthorizationSignedResponseAlg string `json:"authorization_signed_response_alg,omitempty"`

	// JWKS is the client's JWK Set as raw JSON (RFC 7591 §2), for
	// private_key_jwt with keys sent inline. Use it or JWKSURI, not both.
	JWKS json.RawMessage `json:"jwks,omitempty"`

	// JWKSURI is where the AS fetches the client's JWK Set (RFC 7591 §2).
	JWKSURI string `json:"jwks_uri,omitempty"`

	// TokenEndpointAuthSigningAlg pins the algorithm of this client's
	// private_key_jwt assertions (OIDC Registration §2).
	TokenEndpointAuthSigningAlg string `json:"token_endpoint_auth_signing_alg,omitempty"`

	// LogoURI, PolicyURI and TOSURI are shown on the consent page (RFC 7591 §2).
	LogoURI   string `json:"logo_uri,omitempty"`
	PolicyURI string `json:"policy_uri,omitempty"`
	TOSURI    string `json:"tos_uri,omitempty"`

	// SubjectType is "public" or "pairwise" (OIDC Core §8), and
	// SectorIdentifierURI names the pairwise sector (OIDC Registration §5).
	SubjectType         string `json:"subject_type,omitempty"`
	SectorIdentifierURI string `json:"sector_identifier_uri,omitempty"`

	// UserinfoSignedResponseAlg asks for userinfo as a signed JWT (OIDC
	// Registration §2). It must be one the AS lists in
	// userinfo_signing_alg_values_supported.
	UserinfoSignedResponseAlg string `json:"userinfo_signed_response_alg,omitempty"`

	// BackchannelLogoutURI receives logout tokens (OIDC Back-Channel
	// Logout §2.2), with a sid in them when BackchannelLogoutSessionRequired.
	BackchannelLogoutURI             string `json:"backchannel_logout_uri,omitempty"`
	BackchannelLogoutSessionRequired bool   `json:"backchannel_logout_session_required,omitempty"`

	// AuthorizationDetailsTypes lists the RFC 9396 authorization_details
	// types this client may request.
	AuthorizationDetailsTypes []string `json:"authorization_details_types,omitempty"`
}

// ClientRegistrationResponse is the parsed response from a DCR endpoint,
// extended with the RFC 7592 §3 management credentials so callers can
// subsequently use GetRegistration / UpdateRegistration / DeleteRegistration
// against the issuer's management endpoint.
//
// See: https://www.rfc-editor.org/rfc/rfc7591#section-3.2.1
// See: https://www.rfc-editor.org/rfc/rfc7592#section-3
type ClientRegistrationResponse struct {
	ClientID                string   `json:"client_id"`
	ClientSecret            string   `json:"client_secret,omitempty"`
	ClientIDIssuedAt        int64    `json:"client_id_issued_at,omitempty"`
	ClientSecretExpiresAt   int64    `json:"client_secret_expires_at,omitempty"`
	ClientName              string   `json:"client_name,omitempty"`
	ClientURI               string   `json:"client_uri,omitempty"`
	RedirectURIs            []string `json:"redirect_uris,omitempty"`
	GrantTypes              []string `json:"grant_types,omitempty"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method,omitempty"`
	Scope                   string   `json:"scope,omitempty"`

	// DPoPBoundAccessTokens is the AS's record of the RFC 9449 §5.2
	// setting. An AS that ignores the field leaves it false.
	DPoPBoundAccessTokens bool `json:"dpop_bound_access_tokens,omitempty"`

	// RequirePushedAuthorizationRequests is the AS's record of RFC 9126 §6
	// require_pushed_authorization_requests for this client.
	RequirePushedAuthorizationRequests bool `json:"require_pushed_authorization_requests,omitempty"`

	// RequireSignedRequestObject and RequestObjectSigningAlg are the AS's
	// record of the client's request-object metadata (RFC 9101 §10.5).
	RequireSignedRequestObject bool   `json:"require_signed_request_object,omitempty"`
	RequestObjectSigningAlg    string `json:"request_object_signing_alg,omitempty"`

	// AuthorizationSignedResponseAlg is the AS's record of the JARM §3
	// authorization_signed_response_alg for this client.
	AuthorizationSignedResponseAlg string `json:"authorization_signed_response_alg,omitempty"`

	// The AS's record of the rest of the client's metadata, as registered.
	// An AS leaves out what it didn't store; RFC 7591 §2 has it ignore
	// metadata it doesn't support, so compare these with what was sent to
	// see what took effect.
	ResponseTypes                    []string `json:"response_types,omitempty"`
	JWKSURI                          string   `json:"jwks_uri,omitempty"`
	TokenEndpointAuthSigningAlg      string   `json:"token_endpoint_auth_signing_alg,omitempty"`
	LogoURI                          string   `json:"logo_uri,omitempty"`
	PolicyURI                        string   `json:"policy_uri,omitempty"`
	TOSURI                           string   `json:"tos_uri,omitempty"`
	SubjectType                      string   `json:"subject_type,omitempty"`
	SectorIdentifierURI              string   `json:"sector_identifier_uri,omitempty"`
	UserinfoSignedResponseAlg        string   `json:"userinfo_signed_response_alg,omitempty"`
	BackchannelLogoutURI             string   `json:"backchannel_logout_uri,omitempty"`
	BackchannelLogoutSessionRequired bool     `json:"backchannel_logout_session_required,omitempty"`
	AuthorizationDetailsTypes        []string `json:"authorization_details_types,omitempty"`

	// RFC 7592 §3 — management credentials. RegistrationClientURI is the
	// management endpoint for this specific registration; RegistrationAccessToken
	// is the Bearer token that authorizes calls against it.
	RegistrationAccessToken string `json:"registration_access_token,omitempty"`
	RegistrationClientURI   string `json:"registration_client_uri,omitempty"`
}

// RegisterClient performs RFC 7591 Dynamic Client Registration against the
// given endpoint. Returns the assigned client_id and optional client_secret.
//
// If httpClient is nil, http.DefaultClient is used.
//
// See: https://www.rfc-editor.org/rfc/rfc7591#section-3
func RegisterClient(endpoint string, meta ClientRegistrationRequest, httpClient *http.Client) (*ClientRegistrationResponse, error) {
	if httpClient == nil {
		httpClient = http.DefaultClient
	}

	body, err := json.Marshal(meta)
	if err != nil {
		return nil, fmt.Errorf("marshal DCR request: %w", err)
	}

	resp, err := httpClient.Post(endpoint, "application/json", bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("DCR POST: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read DCR response: %w", err)
	}

	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DCR returned %d: %s", resp.StatusCode, string(respBody))
	}

	var result ClientRegistrationResponse
	if err := json.Unmarshal(respBody, &result); err != nil {
		return nil, fmt.Errorf("parse DCR response: %w (body: %s)", err, string(respBody))
	}
	if result.ClientID == "" {
		return nil, fmt.Errorf("DCR returned empty client_id: %s", string(respBody))
	}

	return &result, nil
}

// ErrRegistrationUnauthorized is returned by GetRegistration (and, in #169 / #170,
// UpdateRegistration / DeleteRegistration) when the authorization server rejects
// the registration access token. Per RFC 7592 the server returns 401 for any
// auth failure — wrong token, missing token, or unknown client_id — so callers
// cannot use this error to distinguish those cases.
var ErrRegistrationUnauthorized = fmt.Errorf("registration management: unauthorized")

// GetRegistrationRequest is the input to GetRegistration.
type GetRegistrationRequest struct {
	// RegistrationClientURI is the management endpoint returned at
	// registration time (RFC 7592 §3 registration_client_uri).
	RegistrationClientURI string
	// RegistrationAccessToken authorizes calls to RegistrationClientURI
	// (RFC 7592 §3).
	RegistrationAccessToken string
	// HTTPClient is used to make the request. nil → http.DefaultClient.
	// Conceptually this is a transport option (analog of gRPC CallOption);
	// it lives on the request struct so the method retains a strict
	// (ctx, req) → (resp, err) signature.
	HTTPClient *http.Client
}

// GetRegistrationResponse wraps the parsed registration metadata. Wrapped
// (rather than returning *ClientRegistrationResponse directly) for symmetry
// with the server-side ClientRegistrationManager interface and so future
// fields can be added without changing the method signature.
type GetRegistrationResponse struct {
	Registration *ClientRegistrationResponse
}

// GetRegistration performs an RFC 7592 §2.1 read of a previously-registered
// client.
//
// The server is required to return 401 for any authentication failure; this
// function maps that case to ErrRegistrationUnauthorized so callers can branch
// on errors.Is. Other non-2xx responses surface as a generic error including
// status code and body for diagnostics.
//
// See: https://www.rfc-editor.org/rfc/rfc7592#section-2.1
func GetRegistration(ctx context.Context, req *GetRegistrationRequest) (*GetRegistrationResponse, error) {
	if req == nil {
		return nil, fmt.Errorf("request is required")
	}
	if req.RegistrationClientURI == "" {
		return nil, fmt.Errorf("registration_client_uri is required")
	}
	if req.RegistrationAccessToken == "" {
		return nil, fmt.Errorf("registration_access_token is required")
	}
	httpClient := req.HTTPClient
	if httpClient == nil {
		httpClient = http.DefaultClient
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, req.RegistrationClientURI, nil)
	if err != nil {
		return nil, fmt.Errorf("build GetRegistration request: %w", err)
	}
	httpReq.Header.Set("Authorization", "Bearer "+req.RegistrationAccessToken)
	httpReq.Header.Set("Accept", "application/json")

	resp, err := httpClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("GetRegistration GET: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read GetRegistration response: %w", err)
	}

	if resp.StatusCode == http.StatusUnauthorized {
		return nil, ErrRegistrationUnauthorized
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GetRegistration returned %d: %s", resp.StatusCode, string(body))
	}

	var result ClientRegistrationResponse
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, fmt.Errorf("parse GetRegistration response: %w (body: %s)", err, string(body))
	}
	if result.ClientID == "" {
		return nil, fmt.Errorf("GetRegistration returned empty client_id: %s", string(body))
	}
	return &GetRegistrationResponse{Registration: &result}, nil
}

// UpdateRegistrationRequest is the input to UpdateRegistration.
type UpdateRegistrationRequest struct {
	RegistrationClientURI   string
	RegistrationAccessToken string
	// ClientID is the client's existing client_id. Required by RFC 7592 §2.2;
	// auto-filled into Metadata.ClientID by the SDK before sending if the
	// caller hasn't already set it.
	ClientID string
	// Metadata is the full RFC 7591/7592 client metadata that will replace
	// the existing registration. Treated as a full replacement (not PATCH).
	Metadata ClientRegistrationRequest
	// HTTPClient — see GetRegistrationRequest for rationale.
	HTTPClient *http.Client
}

// UpdateRegistrationResponse wraps the post-update registration. Registration
// includes the rotated registration_access_token, which supersedes the one in
// the request. Callers MUST persist the new token before discarding the old
// one.
type UpdateRegistrationResponse struct {
	Registration *ClientRegistrationResponse
}

// DeleteRegistrationRequest is the input to DeleteRegistration.
type DeleteRegistrationRequest struct {
	RegistrationClientURI   string
	RegistrationAccessToken string
	// HTTPClient — see GetRegistrationRequest for rationale.
	HTTPClient *http.Client
}

// DeleteRegistrationResponse is intentionally empty today: the AS returns
// 204 No Content with no body. Wrapped struct preserves the convention's
// (ctx, *Req) → (*Resp, error) shape and gives forward-compat headroom.
type DeleteRegistrationResponse struct{}

// UpdateRegistration performs an RFC 7592 §2.2 full-replace update.
//
// On success the AS rotates the registration_access_token; the new token
// surfaces on the response.
//
// Maps server responses:
//   - 200 OK → returns the parsed response (with the rotated token)
//   - 401 → ErrRegistrationUnauthorized
//   - 400 → returns a generic error including the AS's error_description
//   - others → generic error including status + body
//
// See: https://www.rfc-editor.org/rfc/rfc7592#section-2.2
func UpdateRegistration(ctx context.Context, req *UpdateRegistrationRequest) (*UpdateRegistrationResponse, error) {
	if req == nil {
		return nil, fmt.Errorf("request is required")
	}
	if req.RegistrationClientURI == "" {
		return nil, fmt.Errorf("registration_client_uri is required")
	}
	if req.RegistrationAccessToken == "" {
		return nil, fmt.Errorf("registration_access_token is required")
	}
	if req.ClientID == "" {
		return nil, fmt.Errorf("clientID is required (RFC 7592 §2.2)")
	}
	httpClient := req.HTTPClient
	if httpClient == nil {
		httpClient = http.DefaultClient
	}

	// RFC 7592 §2.2 requires the body's client_id to match the registered
	// identifier; auto-fill if the caller hasn't set it explicitly.
	md := req.Metadata
	if md.ClientID == "" {
		md.ClientID = req.ClientID
	}

	body, err := json.Marshal(md)
	if err != nil {
		return nil, fmt.Errorf("marshal UpdateRegistration request: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPut, req.RegistrationClientURI, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("build UpdateRegistration request: %w", err)
	}
	httpReq.Header.Set("Authorization", "Bearer "+req.RegistrationAccessToken)
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json")

	resp, err := httpClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("UpdateRegistration PUT: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read UpdateRegistration response: %w", err)
	}

	if resp.StatusCode == http.StatusUnauthorized {
		return nil, ErrRegistrationUnauthorized
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("UpdateRegistration returned %d: %s", resp.StatusCode, string(respBody))
	}

	var result ClientRegistrationResponse
	if err := json.Unmarshal(respBody, &result); err != nil {
		return nil, fmt.Errorf("parse UpdateRegistration response: %w (body: %s)", err, string(respBody))
	}
	if result.ClientID == "" {
		return nil, fmt.Errorf("UpdateRegistration returned empty client_id: %s", string(respBody))
	}
	if result.RegistrationAccessToken == "" {
		return nil, fmt.Errorf("UpdateRegistration response missing registration_access_token")
	}
	return &UpdateRegistrationResponse{Registration: &result}, nil
}

// DeleteRegistration performs an RFC 7592 §2.3 deletion. After it returns
// successfully the AS has removed the registration and invalidated the
// signing credentials, so any tokens already issued under this client_id
// will fail subsequent validation.
//
// Maps server responses:
//   - 204 No Content → nil error + empty response struct
//   - 401 → ErrRegistrationUnauthorized
//   - others → generic error including status + body
//
// See: https://www.rfc-editor.org/rfc/rfc7592#section-2.3
func DeleteRegistration(ctx context.Context, req *DeleteRegistrationRequest) (*DeleteRegistrationResponse, error) {
	if req == nil {
		return nil, fmt.Errorf("request is required")
	}
	if req.RegistrationClientURI == "" {
		return nil, fmt.Errorf("registration_client_uri is required")
	}
	if req.RegistrationAccessToken == "" {
		return nil, fmt.Errorf("registration_access_token is required")
	}
	httpClient := req.HTTPClient
	if httpClient == nil {
		httpClient = http.DefaultClient
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodDelete, req.RegistrationClientURI, nil)
	if err != nil {
		return nil, fmt.Errorf("build DeleteRegistration request: %w", err)
	}
	httpReq.Header.Set("Authorization", "Bearer "+req.RegistrationAccessToken)

	resp, err := httpClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("DeleteRegistration DELETE: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNoContent {
		return &DeleteRegistrationResponse{}, nil
	}
	if resp.StatusCode == http.StatusUnauthorized {
		return nil, ErrRegistrationUnauthorized
	}
	body, _ := io.ReadAll(resp.Body)
	return nil, fmt.Errorf("DeleteRegistration returned %d: %s", resp.StatusCode, string(body))
}
