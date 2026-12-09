package apiauth

import (
	"encoding/json"
	"errors"
	"net/http"

	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"

	"github.com/panyam/oneauth/core"
	"github.com/panyam/oneauth/httpauth"
	"github.com/panyam/oneauth/tracing"
)

// RevocationHandler implements OAuth 2.0 Token Revocation (RFC 7009).
// It is a thin HTTP wrapper over TokenRevoker (core logic) and
// ClientAuthenticator (caller verification).
//
// See: https://www.rfc-editor.org/rfc/rfc7009
type RevocationHandler struct {
	// Revoker performs the actual token revocation (transport-independent).
	Revoker TokenRevoker

	// Authenticator verifies the caller's client credentials.
	Authenticator ClientAuthenticator

	// AppStore finds a client's registration. With it, a client
	// registered as public (token_endpoint_auth_method none) revokes its
	// own tokens with client_id alone, which RFC 7009 §2.1 allows, since it
	// has no credentials to present (issue 598). Nil requires credentials
	// from every client.
	AppStore core.AppRegistrationStore

	// AcceptedAudiences are the URLs the AS will accept as the
	// `aud` claim of a private_key_jwt / client_secret_jwt client
	// assertion (OIDC Core §9). When empty the URL of the request
	// is used as a fallback.
	AcceptedAudiences []string

	// TrustedProxies are the reverse proxies whose X-Forwarded-Proto is
	// believed when the audience is derived from the request (empty
	// AcceptedAudiences), so a TLS-terminating proxy yields an https
	// audience. Empty uses r.TLS alone.
	TrustedProxies core.TrustedProxies

	// TracerProvider opts the revocation endpoint into SEP-414 tracing.
	// When set, ServeHTTP extracts an inbound `traceparent` header and
	// emits an `oneauth.revoke` span. Nil keeps the handler on the
	// no-op fast path.
	TracerProvider trace.TracerProvider
}

// Construction of a RevocationHandler now happens via
// OneAuth.RevocationHTTPHandler() — the legacy APIAuth-based
// constructor was removed in #298.

// ServeHTTP handles POST /oauth/revoke per RFC 7009.
func (h *RevocationHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ctx, span := tracing.Tracer(h.TracerProvider, tracing.InstrumentationName).
		Start(tracing.Extract(r), "oneauth.revoke", trace.WithSpanKind(trace.SpanKindServer))
	defer span.End()
	r = r.WithContext(ctx)

	if r.Method != http.MethodPost {
		span.SetStatus(codes.Error, "method not allowed")
		w.Header().Set("Allow", "POST")
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	httpauth.CapRequestBody(w, r)
	if err := r.ParseForm(); err != nil {
		h.errorResponse(w, "invalid_request", "malformed request body", http.StatusBadRequest)
		return
	}
	if gErr := checkFormParams(r); gErr != nil {
		h.errorResponse(w, gErr.Code, gErr.Description, gErr.Status)
		return
	}

	clientID, gErr := h.authenticate(r)
	if gErr != nil {
		if gErr.Code == "invalid_client" {
			w.Header().Set("WWW-Authenticate", `Basic realm="revocation"`)
		}
		h.errorResponse(w, gErr.Code, gErr.Description, gErr.Status)
		return
	}

	// RFC 7009 §2.1: token is REQUIRED.
	token := r.PostForm.Get("token")
	if token == "" {
		h.errorResponse(w, "invalid_request", "token parameter is required", http.StatusBadRequest)
		return
	}
	hint := r.PostForm.Get("token_type_hint")

	_, err := h.Revoker.Revoke(r.Context(), &RevokeRequest{Token: token, TokenTypeHint: hint, ClientID: clientID})
	if errors.Is(err, ErrRevokeNotOwner) {
		// RFC 7009 §2.1: refuse, and tell the client.
		span.SetStatus(codes.Error, "token not owned by client")
		h.errorResponse(w, "invalid_request", "the token was not issued to this client", http.StatusBadRequest)
		return
	}

	// RFC 7009 §2.2: 200 OK, including for tokens that were invalid
	h.okResponse(w)
}

// authenticate returns the client the revocation is for. A client with
// credentials authenticates as at the token endpoint. A client sending
// only client_id is accepted when it is registered as public, since it has
// no credentials (RFC 7009 §2.1), and never under FAPI 2.0, which has no
// public clients. Anything else is invalid_client.
func (h *RevocationHandler) authenticate(r *http.Request) (string, *GrantError) {
	unauthenticated := &GrantError{Code: "invalid_client", Description: "Authentication required", Status: http.StatusUnauthorized}
	creds, ok := extractClientCredentials(r, nil)
	if !ok {
		clientID := r.PostForm.Get("client_id")
		if clientID == "" || isFAPI(h.Authenticator) {
			return "", unauthenticated
		}
		reg, gErr := clientRegistration(r.Context(), h.AppStore, clientID)
		if gErr != nil {
			return "", gErr
		}
		if reg == nil || isConfidentialAuthMethod(reg.TokenEndpointAuthMethod) {
			return "", unauthenticated
		}
		return clientID, nil
	}
	creds.Audiences = h.AcceptedAudiences
	if len(creds.Audiences) == 0 {
		creds.Audiences = []string{derivedAudience(r, h.TrustedProxies)}
	}
	authed, err := h.Authenticator.AuthenticateClient(r.Context(), creds)
	if err != nil {
		return "", &GrantError{Code: "invalid_client", Description: "Invalid client credentials", Status: http.StatusUnauthorized}
	}
	return authed.ClientID, nil
}

// okResponse sends 200 OK with no body (RFC 7009 §2.2).
func (h *RevocationHandler) okResponse(w http.ResponseWriter) {
	w.WriteHeader(http.StatusOK)
}

// errorResponse sends a JSON error (only for auth failures).
func (h *RevocationHandler) errorResponse(w http.ResponseWriter, errCode, description string, status int) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{
		"error":             errCode,
		"error_description": core.OAuthErrorDescription(description),
	})
}
