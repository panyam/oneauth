package apiauth

import (
	"context"
	"net/http"
	"net/url"
	"time"

	"github.com/panyam/oneauth/core"
	"github.com/panyam/oneauth/httpauth"
)

// AuthorizeMountConfig configures MountAuthorize. Mirrors the
// MountDeviceFlow pattern: the helper owns route placement and
// handler construction; callers supply dependencies + the
// host-specific integration points (session lookup, CSRF token source,
// optional middleware wrapping the browser routes).
//
// A minimal valid configuration sets APIAuth (with AuthorizationCodeStore
// populated), IssuerURL, SubjectFromRequest, and CSRFTokenFromRequest.
// Everything else has sensible defaults — the helper deliberately
// keeps the knob count low so the reference server and tests both
// reach for it instead of hand-wiring the two routes.
type AuthorizeMountConfig struct {
	// OneAuth is the source of AuthorizationCodeStore (required for
	// the authorize handler and the redemption path) and AppStore
	// (used by the consent screen to render client_name and by the
	// handler to validate redirect_uri allowlists). Required.
	OneAuth *OneAuth

	// IssuerURL is the AS's issuer identifier. Echoed on the redirect
	// as `iss` per RFC 9207 when EmitIssParameter is true. Required.
	IssuerURL string

	// EmitIssParameter toggles RFC 9207 `iss` emission on the
	// authorization-response redirect. Pair with
	// ASServerMetadata.AuthorizationResponseIssParameterSupported so
	// the AS's advertisement matches the wire behavior.
	EmitIssParameter bool

	// RedirectURIValidator, when non-nil, overrides AppStore-based
	// (client_id, redirect_uri) validation. See
	// AuthorizationHandler.RedirectURIValidator for details.
	RedirectURIValidator func(ctx context.Context, clientID, redirectURI string) error

	// AllowAnyRedirectURI lets /authorize run with neither an AppStore on
	// OneAuth nor a RedirectURIValidator, accepting any redirect_uri.
	// Without it such a mount refuses every request, since there is
	// nothing to check redirect_uri against. Test fixtures and
	// conformance harnesses only.
	AllowAnyRedirectURI bool

	// RedirectOverride, when non-nil, lets conformance scenarios
	// mutate / strip / corrupt the redirect query values before
	// they are encoded. Production deployments leave this nil. See
	// AuthorizationHandler.RedirectOverride.
	RedirectOverride func(values url.Values)

	// Expiry overrides DefaultAuthorizationCodeExpiry. Zero keeps the
	// default.
	Expiry time.Duration

	// SubjectFromRequest returns the authenticated subject ("" if the
	// user is unauthenticated). Wire `httpauth.Middleware.GetLoggedInSubject`
	// or a cookie-reading equivalent. Required.
	SubjectFromRequest func(r *http.Request) string

	// AuthTimeFromRequest returns when the logged-in user authenticated,
	// reported as the ID token's `auth_time`. Optional; nil leaves the
	// claim out. See AuthorizeVerificationHandler.AuthTimeFromRequest.
	AuthTimeFromRequest func(r *http.Request) time.Time

	// AuthContextFromRequest says how the logged-in user authenticated,
	// reported as the ID token's `acr` and `amr`. Optional; nil leaves
	// both out. See AuthorizeVerificationHandler.AuthContextFromRequest.
	AuthContextFromRequest func(r *http.Request, acrValues []string) AuthContext

	// CSRFTokenFromRequest returns the per-request CSRF token to
	// embed in the rendered HTML form. Wire `httpauth.CSRFToken`.
	// Required.
	CSRFTokenFromRequest func(r *http.Request) string

	// PushedStore opts the mount into RFC 9126. When set, POST /par is
	// mounted alongside the authorize routes and /authorize resolves a
	// `request_uri` against this store. Nil leaves PAR off and makes
	// /authorize reject any request carrying a request_uri.
	//
	// /par is a back-channel endpoint, so it is mounted WITHOUT
	// BrowserMiddleware: the client calls it directly, and a CSRF or
	// session wrapper there would reject a legitimate push.
	PushedStore core.PushedAuthorizationRequestStore

	// RequirePushedRequests refuses any authorization request that did
	// not come through /par (RFC 9126 §4). Pair it with
	// ASServerMetadata.RequirePushedAuthorizationRequests so clients
	// discover the policy rather than meeting it as an error.
	RequirePushedRequests bool

	// PushedRequestExpiry overrides DefaultPushedRequestExpiry for
	// minted request_uri values.
	PushedRequestExpiry time.Duration

	// LoginRedirectURL is where Consent / Decide redirect
	// unauthenticated users. Empty defaults to "/auth/login".
	LoginRedirectURL string

	// LoginNextParam names the query parameter used to round-trip the
	// post-login return URL. Empty defaults to "next".
	LoginNextParam string

	// Templates overrides the built-in HTML pages. Nil uses the
	// package defaults — fine for first-light deployments and tests.
	Templates *AuthorizeTemplates

	// ConsentStore remembers approvals so a request an earlier one
	// covers skips the consent screen, and prompt=none can succeed. Nil
	// shows the screen every time. See
	// AuthorizeVerificationHandler.ConsentStore.
	ConsentStore core.ConsentStore

	// ConsentLifetime is how long a remembered approval counts. Zero uses
	// DefaultConsentLifetime.
	ConsentLifetime time.Duration

	// AutoApproveSubject short-circuits the consent screen for
	// conformance fixtures. Empty disables auto-approve. NEVER set
	// in production deployments.
	AutoApproveSubject string

	// BrowserMiddleware, when non-nil, wraps both /authorize routes.
	// Production wires `httpauth.CSRFMiddleware.Protect` here so POST
	// submissions are CSRF-protected; tests pass nil because they
	// drive the routes directly. The GET path is wrapped too so the
	// CSRF cookie is set on first render.
	BrowserMiddleware func(http.Handler) http.Handler
}

// MountAuthorize stamps the two RFC 6749 §4.1 authorize routes onto
// mux:
//
//	GET  /authorize  → AuthorizeVerificationHandler.Consent (browser form)
//	POST /authorize  → AuthorizeVerificationHandler.Decide  (browser form)
//
// A POST without an `action` field is an authorization request sent by
// POST (OIDC Core §3.1.2.1), not a consent decision. It gets a 303 to
// GET /authorize with the same parameters, before BrowserMiddleware runs,
// so CSRF protection still covers every consent decision. A custom
// consent template must therefore post `action` (approve or deny).
//
// Both routes share the same backing AuthorizeVerificationHandler and,
// when cfg.BrowserMiddleware is non-nil, are wrapped with it.
//
// Panics if cfg.OneAuth is nil, cfg.OneAuth.AuthorizationCodeStore is
// nil, cfg.IssuerURL is empty, or the required function fields are
// nil — those are programming errors the caller cannot meaningfully
// recover from at request time.
//
// Does NOT advertise authorization_endpoint, response_types_supported,
// or code_challenge_methods_supported in AS metadata — the caller
// supplies those on the ASServerMetadata struct passed to
// MountASMetadata.
func MountAuthorize(mux *http.ServeMux, cfg AuthorizeMountConfig) {
	if cfg.OneAuth == nil {
		panic("apiauth: MountAuthorize: cfg.OneAuth is required")
	}
	if cfg.OneAuth.AuthorizationCodeStore == nil {
		panic("apiauth: MountAuthorize: cfg.OneAuth.AuthorizationCodeStore is required (RFC 6749 §4.1 needs persistence)")
	}
	if cfg.IssuerURL == "" {
		panic("apiauth: MountAuthorize: cfg.IssuerURL is required (RFC 9207 needs the issuer URL even when EmitIssParameter is off, for future hardening)")
	}
	if cfg.OneAuth.FAPI2 {
		// FAPI 2.0 §5.3.2.2: PAR only, short-lived codes and request_uris.
		if cfg.PushedStore == nil {
			panic("apiauth: MountAuthorize: OneAuth.FAPI2 needs cfg.PushedStore, since FAPI 2.0 accepts authorization requests only through PAR")
		}
		cfg.RequirePushedRequests = true
		cfg.Expiry = capLifetime(cfg.Expiry, fapi2MaxCodeLifetime)
		cfg.PushedRequestExpiry = capLifetime(cfg.PushedRequestExpiry, fapi2MaxRequestURILifetime)
	}
	if cfg.SubjectFromRequest == nil {
		panic("apiauth: MountAuthorize: cfg.SubjectFromRequest is required")
	}
	if cfg.CSRFTokenFromRequest == nil {
		panic("apiauth: MountAuthorize: cfg.CSRFTokenFromRequest is required")
	}

	authzHandler := &AuthorizationHandler{
		Store:                 cfg.OneAuth.AuthorizationCodeStore,
		AllowedResources:      cfg.OneAuth.AllowedResources,
		AppStore:              cfg.OneAuth.AppStore,
		RedirectURIValidator:  cfg.RedirectURIValidator,
		AllowAnyRedirectURI:   cfg.AllowAnyRedirectURI,
		IssuerURL:             cfg.IssuerURL,
		EmitIssParameter:      cfg.EmitIssParameter,
		RedirectOverride:      cfg.RedirectOverride,
		Expiry:                cfg.Expiry,
		AllowPlainPKCE:        cfg.OneAuth.AllowPlainPKCE,
		PKCEPolicy:            cfg.OneAuth.PKCEPolicy,
		PushedStore:           cfg.PushedStore,
		RequirePushedRequests: cfg.RequirePushedRequests,
		ResponseSigner:        cfg.OneAuth.AuthorizationResponseSigner,
		RequestObjects:        cfg.OneAuth.RequestObjects,
	}
	if cfg.OneAuth.AllowImplicit && cfg.OneAuth.IDTokenIssuer != nil {
		authzHandler.Implicit = &ImplicitTokens{Issuer: cfg.OneAuth.Issuer, IDTokens: cfg.OneAuth.IDTokenIssuer}
	}

	verifier := &AuthorizeVerificationHandler{
		Authorization:          authzHandler,
		AppStore:               cfg.OneAuth.AppStore,
		SubjectFromRequest:     cfg.SubjectFromRequest,
		AuthTimeFromRequest:    cfg.AuthTimeFromRequest,
		AuthContextFromRequest: cfg.AuthContextFromRequest,
		CSRFTokenFromRequest:   cfg.CSRFTokenFromRequest,
		LoginRedirectURL:       cfg.LoginRedirectURL,
		LoginNextParam:         cfg.LoginNextParam,
		Templates:              cfg.Templates,
		AutoApproveSubject:     cfg.AutoApproveSubject,
		ConsentStore:           cfg.ConsentStore,
		ConsentLifetime:        cfg.ConsentLifetime,
	}

	wrap := cfg.BrowserMiddleware
	if wrap == nil {
		wrap = func(h http.Handler) http.Handler { return h }
	}
	mux.Handle("GET /authorize", wrap(http.HandlerFunc(verifier.Consent)))
	mux.Handle("POST /authorize", postedAuthorizationRequest(wrap(http.HandlerFunc(verifier.Decide))))

	if cfg.PushedStore != nil {
		mux.Handle("POST /par", &PARHandler{
			Authorization:     authzHandler,
			Store:             cfg.PushedStore,
			Authenticator:     cfg.OneAuth.Authenticator,
			AppStore:          cfg.OneAuth.AppStore,
			DPoP:              cfg.OneAuth.DPoP,
			Expiry:            cfg.PushedRequestExpiry,
			AcceptedAudiences: cfg.OneAuth.AcceptedAudiences,
			TrustedProxies:    cfg.OneAuth.TrustedProxies,
		})
	}
}

// postedAuthorizationRequest sends a POST without an `action` field to
// GET /authorize with the same parameters, and passes every other POST to
// decide. The consent form always posts `action`, and an authorization
// request never does, so `action` tells the two apart. The redirect skips
// decide's CSRF check, which is safe because it only replays the request
// as the GET that any site can already send.
func postedAuthorizationRequest(decide http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpauth.CapRequestBody(nil, r)
		if err := r.ParseForm(); err != nil {
			writeOAuthError(w, http.StatusBadRequest, "invalid_request", "could not parse form body")
			return
		}
		if r.PostForm.Has("action") {
			decide.ServeHTTP(w, r)
			return
		}
		http.Redirect(w, r, r.URL.Path+"?"+r.PostForm.Encode(), http.StatusSeeOther)
	})
}
