package main

import (
	"context"
	"crypto"
	"embed"
	"encoding/json"
	"flag"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"cloud.google.com/go/datastore"
	secretmanager "cloud.google.com/go/secretmanager/apiv1"
	"cloud.google.com/go/secretmanager/apiv1/secretmanagerpb"
	"github.com/golang-jwt/jwt/v5"
	"github.com/panyam/oneauth/accounts"
	"github.com/panyam/oneauth/admin"
	"github.com/panyam/oneauth/apiauth"
	"github.com/panyam/oneauth/core"
	"github.com/panyam/oneauth/httpauth"
	"github.com/panyam/oneauth/keys"
	"github.com/panyam/oneauth/localauth"
	fsstore "github.com/panyam/oneauth/stores/fs"
	gaestore "github.com/panyam/oneauth/stores/gae"
	gormstore "github.com/panyam/oneauth/stores/gorm"
	"github.com/panyam/oneauth/utils"
	"golang.org/x/oauth2"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

// issuerClientID is the keystore client_id under which the asymmetric issuer
// signing key is registered when JWT.SigningAlg is RS256/ES256. The JWKS
// handler iterates all asymmetric keys in the keystore — this constant gives
// the issuer's identity a stable, recognizable name in admin tooling.
const issuerClientID = "oneauth-issuer"

//go:embed templates/*.html
var templateFS embed.FS

// pageTemplates maps page name → template set (layout + that page's content block).
// Each page is parsed separately so their {{define "content"}} blocks don't collide.
var pageTemplates map[string]*template.Template

func init() {
	pageTemplates = make(map[string]*template.Template)
	pages := []string{
		"index.html", "login.html", "signup.html", "dashboard.html",
		"forgot_password.html", "reset_password.html", "connected_apps.html",
	}
	for _, page := range pages {
		t := template.Must(template.ParseFS(templateFS, "templates/layout.html", "templates/"+page))
		pageTemplates[page] = t
	}
}

func main() {
	configPath := flag.String("config", "oneauth-server.yaml", "Path to config file")
	flag.Parse()

	cfg, err := LoadConfig(*configPath)
	if err != nil {
		log.Fatalf("Failed to load config: %v", err)
	}
	if err := checkTransport(cfg); err != nil {
		log.Fatalf("Invalid server config: %v", err)
	}
	if err := checkSigningSecret(cfg); err != nil {
		log.Fatalf("Invalid server config: %v", err)
	}
	if err := checkPKCE(cfg); err != nil {
		log.Fatalf("Invalid server config: %v", err)
	}
	if err := checkSignup(cfg); err != nil {
		log.Fatalf("Invalid server config: %v", err)
	}
	if err := checkFAPI2(cfg); err != nil {
		log.Fatalf("Invalid server config: %v", err)
	}
	if err := checkOIDC(cfg); err != nil {
		log.Fatalf("Invalid server config: %v", err)
	}
	if err := checkJARM(cfg); err != nil {
		log.Fatalf("Invalid server config: %v", err)
	}
	if err := checkImplicit(cfg); err != nil {
		log.Fatalf("Invalid server config: %v", err)
	}
	if err := checkClientIDMetadataDocuments(cfg); err != nil {
		log.Fatalf("Invalid server config: %v", err)
	}

	handler, cleanup, err := buildServer(cfg)
	if err != nil {
		log.Fatal(err)
	}
	defer cleanup()

	addr := cfg.Server.Host + ":" + cfg.Server.Port
	log.Printf("oneauth-server listening on %s (keystore=%s, user_stores=%s, auth=%s)",
		addr, cfg.KeyStore.Type, cfg.UserStores.Type, cfg.AdminAuth.Type)

	srv := &http.Server{Addr: addr, Handler: handler}
	if cfg.TLS.Enabled {
		srv.TLSConfig = serverTLSConfig()
		log.Fatal(srv.ListenAndServeTLS(cfg.TLS.Cert, cfg.TLS.Key))
	} else {
		log.Fatal(srv.ListenAndServe())
	}
}

// buildServer wires every store, handler and route the config asks for and
// returns the server's root handler, with the security headers applied. main
// serves it; tests drive it in-process with httptest. cleanup removes the
// memory-mode user stores' temp directory. An error names the part of the
// config that could not be built, and nothing is listening yet when it
// returns.
func buildServer(cfg *Config) (handler http.Handler, cleanup func(), err error) {
	// Build KeyStore (optionally wrapped with encryption)
	keyStore, db, err := buildKeyStore(cfg)
	if err != nil {
		return nil, nil, fmt.Errorf("Failed to create KeyStore: %w", err)
	}

	trustedIssuers, stopTrustedIssuers, err := trustedAssertionIssuers(cfg)
	if err != nil {
		return nil, nil, err
	}

	// Build AdminAuth
	adminAuth, err := buildAdminAuth(cfg)
	if err != nil {
		return nil, nil, fmt.Errorf("Failed to create AdminAuth: %w", err)
	}

	// Build user stores (for auth pages)
	stores, err := buildUserStores(cfg, db)
	if err != nil {
		return nil, nil, fmt.Errorf("Failed to create user stores: %w", err)
	}

	// Build AppRegistrar with the configured AppRegistrationStore (issue 167).
	appStore, err := buildAppStore(cfg, db)
	if err != nil {
		return nil, nil, fmt.Errorf("Failed to create AppStore: %w", err)
	}
	registrar := admin.NewAppRegistrarWithStore(keyStore, adminAuth, appStore)
	// Rotated keys stay valid for their grace period: the registrar moves
	// them here, the validator looks here after keyStore, and a sweeper
	// drops them once expired.
	kidStore, err := buildKidStore(cfg, db)
	if err != nil {
		return nil, nil, fmt.Errorf("Failed to create KidStore: %w", err)
	}
	registrar.KidStore = kidStore
	sweepKidStore(kidStore, 10*time.Minute)
	// DCR builds registration_client_uri from this, never from a request's
	// Host header.
	registrar.IssuerBaseURL = publicBaseURL(cfg)
	registrar.AllowPrivateJWKSHosts = cfg.AdminAuth.AllowPrivateClientHosts
	clientCAs, err := clientFetchRootCAs(cfg.AdminAuth.ClientFetchCAFile)
	if err != nil {
		return nil, nil, err
	}
	clientFetcher := &apiauth.ClientJWKSFetcher{AllowPrivateHosts: cfg.AdminAuth.AllowPrivateClientHosts, RootCAs: clientCAs}
	registrar.FetchSectorIdentifier = clientFetcher.SectorRedirectURIs
	registrar.PairwiseSubjects = cfg.CodeFlow.OIDC && cfg.CodeFlow.PairwiseSalt != ""
	registrar.UserinfoSigningAlgs = userinfoSigningAlgs(cfg)
	registrar.AuthorizationSigningAlgs = jarmSigningAlgs(cfg)
	registrar.RequestObjectSigningAlgs = apiauth.RequestObjectSigningAlgsFor(jarConfig(cfg), cfg.FAPI2)
	registrar.AllowImplicit = cfg.CodeFlow.Enabled && cfg.CodeFlow.Implicit
	if cfg.AdminAuth.AllowPrivateClientHosts {
		log.Printf("WARNING: admin_auth.allow_private_client_hosts is on. Clients can make this server fetch from private addresses; use it only for test harnesses.")
	}
	registrationAuth, err := buildRegistrationAuth(cfg)
	if err != nil {
		return nil, nil, fmt.Errorf("Invalid server config: %w", err)
	}
	if registrationAuth != nil {
		registrar.RegistrationAuth = registrationAuth
	}

	// Brute-force limits, on by default (rate_limit block).
	bf, err := buildBruteForce(cfg)
	if err != nil {
		return nil, nil, fmt.Errorf("Invalid rate limit config: %w", err)
	}
	bf.sweep()
	// The admin and DCR routes get their own per-address budget, checked
	// before the admin key, so the key can't be guessed online.
	registrar.TrustedProxies = bf.trustedProxies
	if bf.limiter != nil {
		registrar.AuthRateLimiter = core.NewInMemoryRateLimiter(1, 60)
	}

	// Token blacklist for immediate access token revocation. The password
	// reset hook below and the token endpoint share it.
	blacklist := core.NewInMemoryBlacklist()

	// Build LocalAuth
	localAuth := &localauth.LocalAuth{
		ValidateCredentials: localauth.NewCredentialsValidator(stores.identityStore, stores.channelStore, stores.userStore),
		CreateUser:          localauth.NewCreateUserFunc(stores.userStore, stores.identityStore, stores.channelStore),
		EmailSender:         &localauth.ConsoleEmailSender{},
		TokenStore:          stores.tokenStore,
		BaseURL:             fmt.Sprintf("http://localhost:%s", cfg.Server.Port),
		SignupPolicy:        signupPolicy(cfg),
		HandleUser:          makeHandleUser(cfg),
		VerifyEmail:         localauth.NewVerifyEmailFunc(stores.identityStore, stores.tokenStore),
		UpdatePassword:      localauth.NewUpdatePasswordFunc(stores.identityStore, stores.channelStore),
		AfterPasswordReset:  localauth.NewRevokeSessionsOnResetWithBlacklist(stores.identityStore, stores.refreshTokenStore, blacklist),
		// Redirect-mode for forgot/reset password
		ForgotPasswordURL: "/auth/forgot-password",
		ResetPasswordURL:  "/auth/reset-password",
		OnLoginError: func(err *accounts.AuthError, w http.ResponseWriter, r *http.Request) bool {
			renderTemplate(w, "login.html", map[string]any{"Title": "Login", "Error": err.Message, "Next": loginNext(r.FormValue("next")), "CSRFField": httpauth.CSRFTemplateField(r)})
			return true
		},
		OnSignupError: func(err *accounts.AuthError, w http.ResponseWriter, r *http.Request) bool {
			renderTemplate(w, "signup.html", map[string]any{"Title": "Sign Up", "Error": err.Message, "CSRFField": httpauth.CSRFTemplateField(r)})
			return true
		},
		TrustedProxies: bf.trustedProxies,
	}
	if bf.limiter != nil {
		localAuth.RateLimiter = bf.limiter
		localAuth.Lockout = bf.lockout
	}

	// RFC 9449 DPoP, opt-in via the dpop block. Built before OneAuth because
	// the token endpoint's validator is part of its config.
	dpop, err := buildDPoP(cfg.DPoP, publicBaseURL(cfg))
	if err != nil {
		return nil, nil, fmt.Errorf("Invalid dpop config: %w", err)
	}

	// The device and code stores go into OneAuthConfig: NewOneAuth builds
	// each grant's granter, and the client authenticator's AppStore, from
	// the config, so a store attached to OneAuth afterwards is never read
	// (issue 438). The AppStore drives confidential-client enforcement on
	// redemption (issue 266).
	var deviceStore core.DeviceAuthorizationStore
	if cfg.DeviceFlow.Enabled {
		if deviceStore, err = buildDeviceAuthStore(cfg, db); err != nil {
			return nil, nil, fmt.Errorf("Failed to create DeviceAuthStore: %w", err)
		}
	}
	var codeStore core.AuthorizationCodeStore
	if cfg.CodeFlow.Enabled {
		if codeStore, err = buildAuthorizationCodeStore(cfg, db); err != nil {
			return nil, nil, fmt.Errorf("Failed to create AuthorizationCodeStore: %w", err)
		}
	}
	var flowAppStore core.AppRegistrationStore
	// A token exchange needs the client's registration, for its auth method
	// and its scope limit.
	if cfg.DeviceFlow.Enabled || cfg.CodeFlow.Enabled || exchangeEnabled(cfg) {
		flowAppStore = appStore
	}

	// Build OneAuth (the transport-independent core) + handlers.
	oaCfg := apiauth.OneAuthConfig{
		ClientJWKSFetcher:      clientFetcher,
		AppStore:               flowAppStore,
		DeviceAuthStore:        deviceStore,
		AuthorizationCodeStore: codeStore,
		KeyStore:               keyStore,
		KidStore:               kidStore,
		SigningKey:             []byte(cfg.JWT.SecretKey),
		SigningAlg:             "HS256",
		Issuer:                 cfg.JWT.Issuer,
		Audience:               cfg.JWT.Audience,
		AllowedResources:       cfg.JWT.Resources,
		FAPI2:                  cfg.FAPI2,
		PKCEPolicy:             pkcePolicy(cfg),
		// Client assertions name the issuer or one of these endpoints as
		// aud (RFC 7523 §3). Fixed from public_url rather than derived from
		// each request, which behind a TLS proxy would say http.
		AcceptedAudiences: []string{
			cfg.JWT.Issuer,
			publicBaseURL(cfg),
			publicBaseURL(cfg) + "/api/token",
			publicBaseURL(cfg) + "/oauth/introspect",
			publicBaseURL(cfg) + "/oauth/revoke",
		},
		RefreshStore:        stores.refreshTokenStore,
		Blacklist:           blacklist,
		ValidateCredentials: localAuth.ValidateCredentials,

		DPoP:                        dpop.tokenEndpoint,
		RequireDPoP:                 cfg.DPoP.Require,
		DisableRefreshTokenRotation: cfg.JWT.DisableRefreshTokenRotation,
		TrustedAssertionIssuers:     trustedIssuers,
		ExchangeOwnTokens:           cfg.TokenExchange.OwnTokens,
		TokenExchangePolicy:         exchangePolicy(cfg),
	}

	var signingSource *apiauth.RotatingSigningKey
	// Wire asymmetric signing if configured (issue 184). The public half is
	// registered in the keystore under a stable client_id so the JWKS handler
	// exposes it — remote resource servers can then validate tokens without
	// any shared secret.
	if alg := cfg.JWT.SigningAlg; utils.IsAsymmetricAlg(alg) {
		priv, pubPEM, err := loadOrGenerateSigningKey(cfg.JWT, alg)
		if err != nil {
			return nil, nil, fmt.Errorf("Failed to load/generate %s signing key: %w", alg, err)
		}
		oaCfg.SigningKey = priv
		oaCfg.SigningAlg = alg
		// VerifyKey is the parsed public key. utils.DecodeVerifyKey
		// accepts the same PEM bytes the keystore stores.
		pubKey, err := utils.DecodeVerifyKey(pubPEM, alg)
		if err != nil {
			return nil, nil, fmt.Errorf("Failed to parse issuer public key: %w", err)
		}
		oaCfg.VerifyKey = pubKey

		// Register the public key in the keystore so JWKS exposes it.
		// kid is auto-derived from the key material by the keystore.
		if _, err := keyStore.PutKey(context.Background(), &keys.PutKeyRequest{Record: &keys.KeyRecord{
			ClientID:  issuerClientID,
			Key:       pubPEM,
			Algorithm: alg,
		}}); err != nil {
			return nil, nil, fmt.Errorf("Failed to register issuer public key: %w", err)
		}
		log.Printf("Asymmetric token signing enabled (alg=%s, public key registered as %q for JWKS)", alg, issuerClientID)

		// Sign through a source that POST /admin/signing-key/rotate can
		// rotate. Every key registered as issuerClientID, current or
		// retired, is the server's own (issue 507).
		signingSource, err = apiauth.NewRotatingSigningKey(priv, alg)
		if err != nil {
			return nil, nil, fmt.Errorf("signing key: %w", err)
		}
		oaCfg.SigningKeySource = signingSource
		oaCfg.OwnKeyClientID = issuerClientID
	}
	if cfg.JWT.KeyRotation.Enabled && signingSource == nil {
		return nil, nil, fmt.Errorf("jwt.key_rotation needs an asymmetric jwt.signing_alg (RS256, PS256 or ES256)")
	}

	oaCfg.AllowImplicit = cfg.CodeFlow.Enabled && cfg.CodeFlow.OIDC && cfg.CodeFlow.Implicit
	oaCfg.ClientIDMetadataDocuments = cfg.CodeFlow.Enabled && cfg.CodeFlow.ClientIDMetadataDocuments
	if cfg.CodeFlow.Enabled && cfg.CodeFlow.OIDC {
		oaCfg.OIDC = &apiauth.OIDCConfig{
			UserClaims:   localauth.ProfileClaims(stores.userStore, stores.identityStore),
			PairwiseSalt: []byte(cfg.CodeFlow.PairwiseSalt),
		}
	}

	if cfg.CodeFlow.Enabled && cfg.CodeFlow.JARM.Enabled {
		oaCfg.JARM = &apiauth.JARMConfig{Expiry: cfg.CodeFlow.JARM.Expiry}
	}
	oaCfg.JAR = jarConfig(cfg)

	oa := apiauth.NewOneAuth(oaCfg)
	// ROPC is opt-in post-#294. The reference server wires the granter
	// to preserve the current grant_type=password support — operators
	// who want strict-2.1 compliance leave the granter nil (a future
	// YAML config knob will surface this; today edit this line).
	// Per capability-gating umbrella #344.
	oa.PasswordGranter = apiauth.NewPasswordGranter(apiauth.PasswordGranterConfig{
		Issuer:              oa.Issuer,
		ValidateCredentials: localAuth.ValidateCredentials,
	})
	tokenEndpoint := apiauth.NewTokenEndpointHandler(oa)
	tokenEndpoint.TrustedProxies = bf.trustedProxies
	if bf.limiter != nil {
		tokenEndpoint.RateLimiter = bf.limiter
		tokenEndpoint.Lockout = bf.lockout
	}
	sessions := oa.SessionsHTTPHandler()

	// CSRF middleware for browser form endpoints
	csrf := buildCSRF(cfg)

	// Wire up HTTP server
	mux := http.NewServeMux()

	// Health check
	mux.Handle("GET /static/", staticHandler())

	mux.HandleFunc("GET /_ah/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("ok"))
	})

	// Landing page
	mux.Handle("GET /{$}", csrf.Protect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user := getUserFromCookie(r, cfg.JWT.SecretKey)
		services := []map[string]string{
			{"Name": "DrawApp", "Description": "Drawing collaboration app", "URL": "http://localhost:3001"},
			{"Name": "ChatApp", "Description": "Chat collaboration app", "URL": "http://localhost:3002"},
			{"Name": "Resource Server A", "Description": "JWT-validating resource server", "URL": "http://localhost:4001"},
			{"Name": "Resource Server B", "Description": "JWT-validating resource server", "URL": "http://localhost:4002"},
		}
		renderTemplate(w, "index.html", map[string]any{"Title": "Home", "User": user, "Services": services, "CSRFField": httpauth.CSRFTemplateField(r)})
	})))

	// Auth pages (browser) — wrapped with CSRF protection
	mux.Handle("GET /auth/login", csrf.Protect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		renderTemplate(w, "login.html", map[string]any{"Title": "Login", "Next": loginNext(r.URL.Query().Get("next")), "CSRFField": httpauth.CSRFTemplateField(r)})
	})))
	mux.Handle("POST /auth/login", csrf.Protect(http.HandlerFunc(localAuth.ServeHTTP)))

	mux.Handle("GET /auth/signup", csrf.Protect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		renderTemplate(w, "signup.html", map[string]any{"Title": "Sign Up", "CSRFField": httpauth.CSRFTemplateField(r)})
	})))
	mux.Handle("POST /auth/signup", csrf.Protect(http.HandlerFunc(localAuth.HandleSignup)))

	mux.Handle("GET /auth/forgot-password", csrf.Protect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sent := r.URL.Query().Get("sent") == "true"
		renderTemplate(w, "forgot_password.html", map[string]any{"Title": "Forgot Password", "Sent": sent, "CSRFField": httpauth.CSRFTemplateField(r)})
	})))
	mux.Handle("POST /auth/forgot-password", csrf.Protect(http.HandlerFunc(localAuth.HandleForgotPassword)))

	mux.Handle("GET /auth/reset-password", csrf.Protect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		success := r.URL.Query().Get("success") == "true"
		token := r.URL.Query().Get("token")
		errMsg := r.URL.Query().Get("error")
		renderTemplate(w, "reset_password.html", map[string]any{
			"Title": "Reset Password", "Token": token, "Success": success, "Error": errMsg,
			"CSRFField": httpauth.CSRFTemplateField(r),
		})
	})))
	mux.Handle("POST /auth/reset-password", csrf.Protect(http.HandlerFunc(localAuth.HandleResetPassword)))

	mux.HandleFunc("GET /auth/verify-email", localAuth.HandleVerifyEmail)

	// POST with a CSRF token: a GET logout can be triggered by any page
	// the user visits (CWE-352).
	mux.Handle("POST /auth/logout", csrf.Protect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, sessionCookie(cfg, "", -1))
		http.Redirect(w, r, "/", http.StatusSeeOther)
	})))

	// connectedAppsURL is set when the code flow remembers consent and
	// its store can list grants, so the dashboard links the page.
	var connectedAppsURL string

	// Dashboard (requires auth cookie)
	mux.Handle("GET /dashboard", csrf.Protect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user := getUserFromCookie(r, cfg.JWT.SecretKey)
		if user == "" {
			http.Redirect(w, r, "/auth/login", http.StatusSeeOther)
			return
		}
		userID := getUserIDFromCookie(r, cfg.JWT.SecretKey)
		email := getUserEmailFromCookie(r, cfg.JWT.SecretKey)

		renderTemplate(w, "dashboard.html", map[string]any{
			"Title": "Dashboard", "User": user, "UserID": userID,
			"UserEmail": email, "CSRFField": httpauth.CSRFTemplateField(r),
			"ConnectedAppsURL": connectedAppsURL,
		})
	})))

	// API token endpoint
	mux.Handle("POST /api/token", tokenEndpoint)
	mux.HandleFunc("POST /api/logout", sessions.HandleLogout)

	// JWT-protected API endpoints
	// oa.Validator checks the signature with the key the token endpoint
	// signs with (HS256 secret, or the RS256 / ES256 public key), plus the
	// issuer, token type and blacklist.
	apiMiddleware := &apiauth.APIMiddleware{
		Validator:    oa.Validator,
		JWTSecretKey: cfg.JWT.SecretKey,
		JWTIssuer:    cfg.JWT.Issuer,
		Blacklist:    blacklist,
		DPoP:         dpop.resource,
		RequireDPoP:  cfg.DPoP.RequireAtResource,
	}
	mux.Handle("GET /api/me", apiMiddleware.ValidateToken(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		userID := apiauth.GetSubjectFromAPIContext(r.Context())
		scopes := apiauth.GetScopesFromAPIContext(r.Context())
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"user_id": userID,
			"scopes":  scopes,
		})
	})))
	if oa.OIDC != nil {
		userinfo := oa.UserinfoHTTPHandler(apiMiddleware)
		mux.Handle("GET /userinfo", userinfo)
		mux.Handle("POST /userinfo", userinfo)
	}
	mux.Handle("GET /api/sessions", apiMiddleware.ValidateToken(http.HandlerFunc(sessions.HandleListSessions)))
	mux.Handle("POST /api/logout-all", apiMiddleware.ValidateToken(http.HandlerFunc(sessions.HandleLogoutAll)))

	// Token revocation endpoint — revokes the caller's own access token.
	// The middleware has verified it; the revoker verifies it again before
	// blacklisting its jti, so nothing here reads an unverified JWT.
	mux.Handle("POST /api/revoke", apiMiddleware.ValidateToken(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, token, _ := strings.Cut(r.Header.Get("Authorization"), " ") // Bearer or DPoP
		if _, err := oa.Revoker.Revoke(r.Context(), &apiauth.RevokeRequest{Token: token, TokenTypeHint: "access_token"}); err != nil {
			http.Error(w, "revocation failed", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})))

	// App registration API (wrapped with body size limit)
	mux.Handle("/apps/", httpauth.LimitBody(httpauth.DefaultMaxBodySize)(registrar.Handler()))
	mux.Handle("/apps", httpauth.LimitBody(httpauth.DefaultMaxBodySize)(registrar.Handler()))

	// Token Introspection (RFC 7662) — authenticated via KeyStore
	introspectionHandler := oa.IntrospectionHTTPHandler()
	mux.Handle("POST /oauth/introspect", introspectionHandler)

	// Token Revocation (RFC 7009), advertised as revocation_endpoint.
	mux.Handle("POST /oauth/revoke", oa.RevocationHTTPHandler())

	// JWKS endpoint (public — no auth required)
	jwksHandler := &keys.JWKSHandler{KeyStore: keyStore}
	// Keys retired by a rotation stay in the JWKS for their grace period
	// (issue 421), so a resource server that cached the old key's tokens
	// still verifies them.
	if lister, ok := kidStore.(keys.KidLister); ok {
		jwksHandler.RetiredKeys = lister
	}
	if cfg.JWT.KeyRotation.Enabled {
		grace := defaultKeyRotationGrace
		if g := cfg.JWT.KeyRotation.GracePeriod; g != "" {
			if grace, err = time.ParseDuration(g); err != nil || grace <= 0 {
				return nil, nil, fmt.Errorf("jwt.key_rotation.grace_period %q is not a positive duration", g)
			}
		}
		alg := cfg.JWT.SigningAlg
		mux.Handle("/admin/signing-key/rotate", &signingKeyRotator{
			auth: adminAuth, source: signingSource, keyStore: keyStore, kidStore: kidStore, grace: grace,
			generate: func() (crypto.PrivateKey, []byte, error) { return generateSigningKey(alg) },
		})
	}
	mux.HandleFunc("GET /.well-known/jwks.json", jwksHandler.ServeHTTP)

	// AS Metadata / OIDC Discovery (RFC 8414).
	//
	// Issuer is the canonical externally-visible URL — used as the OIDC `iss`
	// claim on every minted token AND as the `issuer` in discovery metadata.
	// When cfg.Server.PublicURL is set, use it verbatim (correct behind
	// reverse proxies and when bind host is 0.0.0.0). Otherwise fall back to
	// scheme://host:port — works for loopback dev but breaks for 0.0.0.0
	// because clients connect via localhost / a routable address. See 184.
	baseURL := publicBaseURL(cfg)

	grantTypes := baseGrantTypes(cfg)
	asMeta := serverASMetadata(cfg, baseURL, cfg.CodeFlow.Enabled)
	if dpop.tokenEndpoint != nil {
		asMeta.DPoPSigningAlgValuesSupported = dpop.tokenEndpoint.SigningAlgValuesSupported()
	}

	// Device Authorization Grant (RFC 8628), opt-in via device_flow.enabled.
	// Mount the routes (OneAuth already has the device store) and
	// advertise the endpoint + grant type in AS metadata so discovery
	// surfaces the capability.
	if cfg.DeviceFlow.Enabled {
		apiauth.MountDeviceFlow(mux, apiauth.DeviceFlowMountConfig{
			OneAuth:                         oa,
			VerificationURI:                 baseURL + "/device",
			VerificationURICompleteTemplate: baseURL + "/device?user_code=%s",
			Expiry:                          cfg.DeviceFlow.Expiry,
			Interval:                        cfg.DeviceFlow.Interval,
			SubjectFromRequest: func(r *http.Request) string {
				return getUserIDFromCookie(r, cfg.JWT.SecretKey)
			},
			CSRFTokenFromRequest: httpauth.CSRFToken,
			LoginRedirectURL:     "/auth/login",
			VerifierMiddleware:   csrf.Protect,
			TrustedProxies:       bf.trustedProxies,
		})

		asMeta.DeviceAuthorizationEndpoint = baseURL + "/device/authorize"
		grantTypes = append(grantTypes, apiauth.DeviceCodeGrantType)
		log.Println("RFC 8628 device flow enabled (/device/authorize + /device + /device/approve)")
	}

	// RFC 6749 §4.1 Authorization Code Grant + PKCE + RFC 9207 iss
	// emission, opt-in via code_flow.enabled. Mounts the consent
	// surface (OneAuth already has the code store) and advertises the
	// endpoint, "code" response type, and "authorization_code" grant
	// type in AS metadata so discovery surfaces the capability.
	if cfg.CodeFlow.Enabled {
		var pushedStore core.PushedAuthorizationRequestStore
		if cfg.CodeFlow.PAR.Enabled {
			pushedStore, err = buildPushedStore(cfg, db)
			if err != nil {
				return nil, nil, fmt.Errorf("Failed to create PushedAuthorizationRequestStore: %w", err)
			}
		}
		var consentStore core.ConsentStore
		if cfg.CodeFlow.Consent.Remember {
			consentStore, err = buildConsentStore(cfg, db)
			if err != nil {
				return nil, nil, fmt.Errorf("Failed to create ConsentStore: %w", err)
			}
		}
		apiauth.MountAuthorize(mux, apiauth.AuthorizeMountConfig{
			ConsentStore:          consentStore,
			ConsentLifetime:       cfg.CodeFlow.Consent.Lifetime,
			PushedStore:           pushedStore,
			RequirePushedRequests: cfg.CodeFlow.PAR.Required,
			OneAuth:               oa,
			IssuerURL:             baseURL,
			EmitIssParameter:      true, // RFC 9207, advertised in serverASMetadata
			Expiry:                cfg.CodeFlow.Expiry,
			SubjectFromRequest: func(r *http.Request) string {
				return getUserIDFromCookie(r, cfg.JWT.SecretKey)
			},
			AuthTimeFromRequest: func(r *http.Request) time.Time {
				return getAuthTimeFromCookie(r, cfg.JWT.SecretKey)
			},
			AuthContextFromRequest: func(_ *http.Request, acrValues []string) apiauth.AuthContext {
				return authContext(cfg, acrValues)
			},
			CSRFTokenFromRequest: httpauth.CSRFToken,
			LoginRedirectURL:     "/auth/login",
			BrowserMiddleware:    csrf.Protect,
		})

		// Remembered approvals get a page where the user can withdraw
		// them (issue 516). It needs a store that can list a user's grants.
		if lister, ok := consentStore.(core.ConsentLister); ok {
			(&connectedApps{
				lister:  lister,
				apps:    oa.AppStore,
				revoker: oa.ClientAccessRevoker(consentStore),
				subject: func(r *http.Request) string { return getUserIDFromCookie(r, cfg.JWT.SecretKey) },
				user:    func(r *http.Request) string { return getUserFromCookie(r, cfg.JWT.SecretKey) },
			}).mount(mux, csrf.Protect)
			connectedAppsURL = connectedAppsPath
		}

		grantTypes = append(grantTypes, apiauth.AuthorizationCodeGrantType)
		grantTypes = append(grantTypes, implicitGrantTypes(cfg)...)
		log.Println("RFC 6749 §4.1 code flow enabled (/authorize + authorization_code grant)")
	}
	if len(trustedIssuers) > 0 {
		grantTypes = append(grantTypes, apiauth.JwtBearerGrantType)
		log.Printf("RFC 7523 jwt-bearer enabled for %d trusted assertion issuer(s)", len(trustedIssuers))
	}
	if exchangeEnabled(cfg) {
		grantTypes = append(grantTypes, apiauth.TokenExchangeGrantType)
		log.Printf("RFC 8693 token-exchange enabled (%d trusted issuer(s), own tokens: %v)", len(trustedIssuers), cfg.TokenExchange.OwnTokens)
	}
	asMeta.GrantTypesSupported = grantTypes

	apiauth.MountASMetadata(mux, asMeta)

	return withSecurityHeaders(mux), func() { stopTrustedIssuers(); stores.Cleanup() }, nil
}

// userStores holds all the store instances needed for auth.
type userStores struct {
	userStore         accounts.UserStore
	identityStore     accounts.IdentityStore
	channelStore      accounts.ChannelStore
	tokenStore        localauth.VerificationTokenStore
	refreshTokenStore core.RefreshTokenStore
	cleanupPath       string // temp dir to remove on shutdown (memory mode)
}

// Cleanup removes the temp directory if this was created in memory mode.
func (s *userStores) Cleanup() {
	if s.cleanupPath != "" {
		os.RemoveAll(s.cleanupPath)
		log.Printf("Cleaned up ephemeral data at %s", s.cleanupPath)
	}
}

func buildUserStores(cfg *Config, db *gorm.DB) (*userStores, error) {
	switch cfg.UserStores.Type {
	case "memory":
		path, err := os.MkdirTemp("", "oneauth-memory-*")
		if err != nil {
			return nil, fmt.Errorf("failed to create temp dir: %w", err)
		}
		log.Printf("Using ephemeral user stores at %s (will be cleaned up on exit)", path)
		return &userStores{
			userStore:         fsstore.NewFSUserStore(path),
			identityStore:     fsstore.NewFSIdentityStore(path),
			channelStore:      fsstore.NewFSChannelStore(path),
			tokenStore:        fsstore.NewFSTokenStore(path),
			refreshTokenStore: fsstore.NewFSRefreshTokenStore(path),
			cleanupPath:       path,
		}, nil

	case "gorm":
		if db == nil {
			return nil, fmt.Errorf("user_stores type=gorm requires keystore type=gorm (shared database)")
		}
		if err := gormstore.AutoMigrate(db); err != nil {
			return nil, fmt.Errorf("failed to run user store migrations: %w", err)
		}
		log.Println("Using GORM user stores (shared database with keystore)")
		return &userStores{
			userStore:         gormstore.NewUserStore(db),
			identityStore:     gormstore.NewIdentityStore(db),
			channelStore:      gormstore.NewChannelStore(db),
			tokenStore:        gormstore.NewTokenStore(db),
			refreshTokenStore: gormstore.NewRefreshTokenStore(db),
		}, nil

	default: // "fs"
		path := cfg.UserStores.FS.Path
		log.Printf("Using filesystem user stores at %s", path)
		return &userStores{
			userStore:         fsstore.NewFSUserStore(path),
			identityStore:     fsstore.NewFSIdentityStore(path),
			channelStore:      fsstore.NewFSChannelStore(path),
			tokenStore:        fsstore.NewFSTokenStore(path),
			refreshTokenStore: fsstore.NewFSRefreshTokenStore(path),
		}, nil
	}
}

func buildKeyStore(cfg *Config) (keys.KeyStorage, *gorm.DB, error) {
	var store keys.KeyStorage
	var db *gorm.DB

	switch cfg.KeyStore.Type {
	case "memory":
		log.Println("Using in-memory KeyStore (not persistent)")
		store = keys.NewInMemoryKeyStore()

	case "fs":
		log.Printf("Using filesystem KeyStore at %s", cfg.KeyStore.FS.Path)
		store = fsstore.NewFSKeyStore(cfg.KeyStore.FS.Path)

	case "gorm":
		var err error
		db, err = openGORM(cfg.KeyStore.GORM)
		if err != nil {
			return nil, nil, err
		}
		if err := gormstore.AutoMigrate(db); err != nil {
			return nil, nil, err
		}
		log.Printf("Using GORM KeyStore (driver=%s)", cfg.KeyStore.GORM.Driver)
		store = gormstore.NewKeyStore(db)

	case "gae":
		ctx := context.Background()
		client, err := datastore.NewClient(ctx, cfg.KeyStore.GAE.Project)
		if err != nil {
			return nil, nil, err
		}
		log.Printf("Using GAE Datastore KeyStore (project=%s, namespace=%s)", cfg.KeyStore.GAE.Project, cfg.KeyStore.GAE.Namespace)
		store = gaestore.NewKeyStore(client, cfg.KeyStore.GAE.Namespace)

	default:
		log.Fatalf("Unknown keystore type: %s", cfg.KeyStore.Type)
		return nil, nil, nil
	}

	// Wrap with encryption if a master key is configured
	if cfg.KeyStore.MasterKey != "" {
		encrypted, err := keys.NewEncryptedKeyStorage(store, cfg.KeyStore.MasterKey)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to create EncryptedKeyStore: %w", err)
		}
		log.Println("KeyStore encryption enabled (AES-256-GCM)")
		if cfg.KeyStore.MigrateLegacy {
			encrypted.AllowLegacyPlaintext = true
			n, err := encrypted.MigrateLegacy(context.Background())
			encrypted.AllowLegacyPlaintext = false
			if err != nil {
				return nil, nil, fmt.Errorf("key_store.migrate_legacy: %w", err)
			}
			log.Printf("KeyStore: encrypted %d legacy record(s); remove key_store.migrate_legacy", n)
		}
		store = encrypted
	} else {
		log.Println("WARNING: ONEAUTH_MASTER_KEY not set — HS256 secrets stored in plaintext")
	}

	return store, db, nil
}

// buildKidStore builds the KidStorage that keeps rotated keys for their
// grace period, on the same backend as the key store (FS under a "kids"
// subdirectory) and encrypted under the same master key. A key retired
// into an unencrypted store would undo the key store's encryption.
func buildKidStore(cfg *Config, db *gorm.DB) (keys.KidStorage, error) {
	var store keys.KidStorage
	switch cfg.KeyStore.Type {
	case "memory":
		store = keys.NewKidStore()
	case "fs":
		store = fsstore.NewFSKidStore(filepath.Join(cfg.KeyStore.FS.Path, "kids"))
	case "gorm":
		store = gormstore.NewKidStore(db)
	case "gae":
		client, err := datastore.NewClient(context.Background(), cfg.KeyStore.GAE.Project)
		if err != nil {
			return nil, err
		}
		store = gaestore.NewKidStore(client, cfg.KeyStore.GAE.Namespace)
	default:
		return nil, fmt.Errorf("unknown keystore type: %s", cfg.KeyStore.Type)
	}
	if cfg.KeyStore.MasterKey == "" {
		return store, nil
	}
	enc, err := keys.NewEncryptedKidStorage(store, cfg.KeyStore.MasterKey)
	if err != nil {
		return nil, err
	}
	return enc, nil
}

// sweepKidStore drops expired grace-period keys every interval. Lookups
// already ignore them; this keeps the store from growing with every
// rotation.
func sweepKidStore(store keys.KidStorage, interval time.Duration) {
	go func() {
		for range time.Tick(interval) {
			if resp, err := store.CleanExpired(context.Background(), &keys.CleanExpiredRequest{}); err != nil {
				log.Printf("KidStore sweep: %v", err)
			} else if resp.Removed > 0 {
				log.Printf("KidStore sweep: removed %d expired key(s)", resp.Removed)
			}
		}
	}()
}

// buildAppStore builds the admin.AppRegistrationStore that AppRegistrar uses
// to persist client registrations across restarts (issue 167; closes parent
// 20). Mirrors buildKeyStore: memory for tests/dev, fs for single-node, gorm
// for production multi-node. Reuses an existing GORM DB connection passed
// from buildKeyStore when both are configured for the same database; opens
// a fresh one otherwise.
// loadOrGenerateSigningKey resolves the asymmetric issuer signing key per
// JWT config. Returns the parsed private key (for token signing) and the
// PEM-encoded public key (for keystore registration → JWKS exposure).
//
// Resolution rules:
//   - PrivateKeyPath set → load from file (production path).
//   - PrivateKeyPath empty + EphemeralSigningKey true → generate a fresh
//     keypair for alg, RSA-2048 for RS256 and P-256 for ES256 (test/dev
//     convenience). Logs prominent warning that tokens will be invalidated
//     on every restart.
//   - Both empty → error. Misconfiguration must fail loudly so production
//     deployments don't silently get ephemeral keys.
func loadOrGenerateSigningKey(cfg JWTConfig, alg string) (priv crypto.PrivateKey, pubPEM []byte, err error) {
	if cfg.PrivateKeyPath != "" {
		data, err := os.ReadFile(cfg.PrivateKeyPath)
		if err != nil {
			return nil, nil, fmt.Errorf("read %s: %w", cfg.PrivateKeyPath, err)
		}
		priv, err = utils.ParsePrivateKeyPEM(data)
		if err != nil {
			return nil, nil, fmt.Errorf("parse private key: %w", err)
		}
		signer, ok := priv.(crypto.Signer)
		if !ok {
			return nil, nil, fmt.Errorf("private key does not implement crypto.Signer")
		}
		pubPEM, err = utils.EncodePublicKeyPEM(signer.Public())
		if err != nil {
			return nil, nil, fmt.Errorf("encode public key: %w", err)
		}
		log.Printf("Loaded %s signing key from %s", alg, cfg.PrivateKeyPath)
		return priv, pubPEM, nil
	}
	if !cfg.EphemeralSigningKey {
		return nil, nil, fmt.Errorf("jwt.signing_alg=%s requires either jwt.private_key_path or jwt.ephemeral_signing_key=true", alg)
	}
	// Test/dev path: ephemeral keypair. Loud warning — tokens go stale on
	// restart, JWKS rotates.
	log.Printf("WARNING: jwt.ephemeral_signing_key=true — generating a fresh %s keypair. "+
		"Tokens issued by this instance will be INVALID after restart. Use jwt.private_key_path in production.", alg)
	return generateSigningKey(alg)
}

// generateSigningKey makes a fresh keypair for alg: RSA-2048 for RS256 and
// PS256, P-256 for ES256. It returns the private key and the public key as PEM.
func generateSigningKey(alg string) (crypto.PrivateKey, []byte, error) {
	generate := func() ([]byte, []byte, error) { return utils.GenerateRSAKeyPair(2048) }
	if alg == "ES256" {
		generate = utils.GenerateECDSAKeyPair
	}
	privPEM, pubPEM, err := generate()
	if err != nil {
		return nil, nil, fmt.Errorf("generate %s keypair: %w", alg, err)
	}
	priv, err := utils.ParsePrivateKeyPEM(privPEM)
	if err != nil {
		return nil, nil, fmt.Errorf("parse generated private key: %w", err)
	}
	return priv, pubPEM, nil
}

func buildAppStore(cfg *Config, sharedDB *gorm.DB) (core.AppRegistrationStore, error) {
	switch cfg.AppStore.Type {
	case "memory":
		log.Println("Using in-memory AppStore (registrations lost on restart)")
		return core.NewInMemoryAppStore(), nil

	case "fs":
		log.Printf("Using filesystem AppStore at %s", cfg.AppStore.FS.Path)
		return fsstore.NewFSAppStore(cfg.AppStore.FS.Path), nil

	case "gorm":
		// Reuse the keystore's DB connection if config matches, otherwise
		// open a fresh one. Reuse keeps the connection pool small for
		// deployments using one DB for both stores; separate is the
		// honest fallback when the configs differ.
		db := sharedDB
		if db == nil || cfg.KeyStore.GORM.DSN != cfg.AppStore.GORM.DSN || cfg.KeyStore.GORM.Driver != cfg.AppStore.GORM.Driver {
			fresh, err := openGORM(cfg.AppStore.GORM)
			if err != nil {
				return nil, err
			}
			db = fresh
		}
		if err := gormstore.AutoMigrate(db); err != nil {
			return nil, err
		}
		log.Printf("Using GORM AppStore (driver=%s)", cfg.AppStore.GORM.Driver)
		return gormstore.NewAppStore(db), nil

	case "gae":
		ctx := context.Background()
		client, err := datastore.NewClient(ctx, cfg.AppStore.GAE.Project)
		if err != nil {
			return nil, err
		}
		log.Printf("Using GAE Datastore AppStore (project=%s, namespace=%s)", cfg.AppStore.GAE.Project, cfg.AppStore.GAE.Namespace)
		return gaestore.NewAppStore(client, cfg.AppStore.GAE.Namespace), nil

	default:
		return nil, fmt.Errorf("unknown app_store type: %s", cfg.AppStore.Type)
	}
}

// buildDeviceAuthStore constructs the DeviceAuthorizationStore backing
// the RFC 8628 device-grant flow. Mirrors buildAppStore. Returns
// (store, nil) on success; only invoked when cfg.DeviceFlow.Enabled is
// true so callers can rely on a non-nil return.
func buildDeviceAuthStore(cfg *Config, sharedDB *gorm.DB) (core.DeviceAuthorizationStore, error) {
	sc := cfg.DeviceFlow.Store
	switch sc.Type {
	case "memory":
		log.Println("Using in-memory DeviceAuthStore (device authorizations lost on restart)")
		return core.NewInMemoryDeviceAuthorizationStore(), nil

	case "fs":
		log.Printf("Using filesystem DeviceAuthStore at %s", sc.FS.Path)
		return fsstore.NewFSDeviceAuthorizationStore(sc.FS.Path), nil

	case "gorm":
		db := sharedDB
		if db == nil || cfg.KeyStore.GORM.DSN != sc.GORM.DSN || cfg.KeyStore.GORM.Driver != sc.GORM.Driver {
			fresh, err := openGORM(sc.GORM)
			if err != nil {
				return nil, err
			}
			db = fresh
		}
		if err := gormstore.AutoMigrate(db); err != nil {
			return nil, err
		}
		log.Printf("Using GORM DeviceAuthStore (driver=%s)", sc.GORM.Driver)
		return gormstore.NewDeviceAuthStore(db), nil

	case "gae":
		ctx := context.Background()
		client, err := datastore.NewClient(ctx, sc.GAE.Project)
		if err != nil {
			return nil, err
		}
		log.Printf("Using GAE Datastore DeviceAuthStore (project=%s, namespace=%s)", sc.GAE.Project, sc.GAE.Namespace)
		return gaestore.NewDeviceAuthStore(client, sc.GAE.Namespace), nil

	default:
		return nil, fmt.Errorf("unknown device_flow.store type: %s", sc.Type)
	}
}

// buildAuthorizationCodeStore constructs the AuthorizationCodeStore
// backing the RFC 6749 §4.1 code grant, on code_flow.store. Mirrors
// buildDeviceAuthStore.
func buildAuthorizationCodeStore(cfg *Config, sharedDB *gorm.DB) (core.AuthorizationCodeStore, error) {
	sc := cfg.CodeFlow.Store
	switch sc.Type {
	case "memory":
		log.Println("Using in-memory AuthorizationCodeStore (authorization codes lost on restart)")
		return core.NewInMemoryAuthorizationCodeStore(), nil
	case "fs":
		log.Printf("Using filesystem AuthorizationCodeStore at %s", sc.FS.Path)
		return fsstore.NewFSAuthorizationCodeStore(sc.FS.Path), nil
	case "gorm":
		db, err := codeFlowDB(cfg, sharedDB)
		if err != nil {
			return nil, err
		}
		log.Printf("Using GORM AuthorizationCodeStore (driver=%s)", sc.GORM.Driver)
		return gormstore.NewAuthorizationCodeStore(db), nil
	case "gae":
		client, err := datastore.NewClient(context.Background(), sc.GAE.Project)
		if err != nil {
			return nil, err
		}
		log.Printf("Using GAE Datastore AuthorizationCodeStore (project=%s, namespace=%s)", sc.GAE.Project, sc.GAE.Namespace)
		return gaestore.NewAuthorizationCodeStore(client, sc.GAE.Namespace), nil
	default:
		return nil, fmt.Errorf("unknown code_flow.store type: %s (want memory, fs, gorm or gae)", sc.Type)
	}
}

// buildPushedStore backs RFC 9126 PAR with the same backend as the
// authorization codes (code_flow.store): pushed requests and the codes
// they produce live and expire together.
func buildPushedStore(cfg *Config, sharedDB *gorm.DB) (core.PushedAuthorizationRequestStore, error) {
	sc := cfg.CodeFlow.Store
	switch sc.Type {
	case "memory":
		return core.NewInMemoryPushedAuthorizationRequestStore(), nil
	case "fs":
		return fsstore.NewFSPushedAuthorizationRequestStore(sc.FS.Path), nil
	case "gorm":
		db, err := codeFlowDB(cfg, sharedDB)
		if err != nil {
			return nil, err
		}
		return gormstore.NewPushedAuthorizationRequestStore(db), nil
	case "gae":
		client, err := datastore.NewClient(context.Background(), sc.GAE.Project)
		if err != nil {
			return nil, err
		}
		return gaestore.NewPushedAuthorizationRequestStore(client, sc.GAE.Namespace), nil
	default:
		return nil, fmt.Errorf("unknown code_flow.store type: %s (want memory, fs, gorm or gae)", sc.Type)
	}
}

// signupPolicy is localauth.PolicyEmailOnly plus the profile claims
// signup.profile_claims lists. It copies the shared policy rather than
// changing it.
func signupPolicy(cfg *Config) *localauth.SignupPolicy {
	p := localauth.PolicyEmailOnly
	p.ProfileClaims = cfg.Signup.ProfileClaims
	return &p
}

// buildConsentStore builds the ConsentStore for code_flow.consent on the
// code_flow.store backend, like buildPushedStore.
func buildConsentStore(cfg *Config, sharedDB *gorm.DB) (core.ConsentStore, error) {
	sc := cfg.CodeFlow.Store
	switch sc.Type {
	case "memory":
		return core.NewInMemoryConsentStore(), nil
	case "fs":
		return fsstore.NewFSConsentStore(sc.FS.Path), nil
	case "gorm":
		db, err := codeFlowDB(cfg, sharedDB)
		if err != nil {
			return nil, err
		}
		return gormstore.NewConsentStore(db), nil
	case "gae":
		client, err := datastore.NewClient(context.Background(), sc.GAE.Project)
		if err != nil {
			return nil, err
		}
		return gaestore.NewConsentStore(client, sc.GAE.Namespace), nil
	default:
		return nil, fmt.Errorf("unknown code_flow.store type: %s (want memory, fs, gorm or gae)", sc.Type)
	}
}

// codeFlowDB returns the database for code_flow.store type gorm: the key
// store's when the DSN and driver match, a new connection otherwise. It
// runs AutoMigrate, which covers the code, pushed-request and consent tables.
func codeFlowDB(cfg *Config, sharedDB *gorm.DB) (*gorm.DB, error) {
	sc := cfg.CodeFlow.Store
	db := sharedDB
	if db == nil || cfg.KeyStore.GORM.DSN != sc.GORM.DSN || cfg.KeyStore.GORM.Driver != sc.GORM.Driver {
		fresh, err := openGORM(sc.GORM)
		if err != nil {
			return nil, err
		}
		db = fresh
	}
	if err := gormstore.AutoMigrate(db); err != nil {
		return nil, err
	}
	return db, nil
}

func openGORM(cfg GORMConfig) (*gorm.DB, error) {
	switch cfg.Driver {
	case "postgres":
		return gorm.Open(postgres.Open(cfg.DSN), &gorm.Config{})
	default:
		log.Fatalf("Unsupported GORM driver: %s (only postgres is supported in the reference server)", cfg.Driver)
		return nil, nil
	}
}

func buildAdminAuth(cfg *Config) (admin.AdminAuth, error) {
	switch cfg.AdminAuth.Type {
	case "none":
		// An open admin API lets anyone rotate a client's secret and read
		// the new one back, so it has to be asked for in so many words.
		if !cfg.AdminAuth.AllowOpen {
			return nil, fmt.Errorf("admin_auth.type none leaves the admin API and registration open to anyone; set admin_auth.allow_open: true to mean it, or use type api-key")
		}
		log.Println("WARNING: admin auth is off (admin_auth.type none, allow_open). Anyone who can reach this server can register clients and rotate their secrets.")
		return admin.NewNoAuth(), nil

	case "api-key":
		key := cfg.AdminAuth.APIKey.Key
		if key == "" {
			var err error
			key, err = fetchSecretManagerKey(cfg)
			if err != nil {
				return nil, fmt.Errorf("admin_auth.api_key.key is required. Set ADMIN_API_KEY, create a Secret Manager secret, or generate one:\n  export ADMIN_API_KEY=\"$(openssl rand -hex 32)\"\nSecret Manager error: %w", err)
			}
			log.Println("Admin API key loaded from Secret Manager")
		}
		return admin.NewAPIKeyAuth(key), nil

	case "":
		return nil, fmt.Errorf("admin_auth.type is required: api-key (recommended), or none with admin_auth.allow_open: true")

	default:
		return nil, fmt.Errorf("unknown admin_auth.type %q (api-key or none)", cfg.AdminAuth.Type)
	}
}

// makeHandleUser returns a HandleUserFunc that sets a JWT cookie for browser sessions.
func makeHandleUser(cfg *Config) accounts.HandleUserFunc {
	return func(authtype string, provider string, token *oauth2.Token, userInfo map[string]any, w http.ResponseWriter, r *http.Request) {
		email, _ := userInfo["email"].(string)
		username, _ := userInfo["username"].(string)
		displayName := email
		if username != "" {
			displayName = username
		}

		// Determine user ID — look it up from userInfo if available
		userID, _ := userInfo["user_id"].(string)
		if userID == "" {
			userID = displayName
		}

		// Create a JWT cookie for browser sessions
		if cfg.JWT.SecretKey != "" {
			claims := jwt.MapClaims{
				"sub":   userID,
				"email": email,
				"name":  displayName,
				"iat":   time.Now().Unix(),
				"exp":   time.Now().Add(24 * time.Hour).Unix(),
				// A browser session, not an API access token: APIMiddleware
				// refuses any type other than "access".
				"type": "session",
			}
			if cfg.JWT.Issuer != "" {
				claims["iss"] = cfg.JWT.Issuer
			}
			jwtToken := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
			tokenString, err := jwtToken.SignedString([]byte(cfg.JWT.SecretKey))
			if err != nil {
				log.Printf("Failed to sign JWT: %v", err)
				http.Error(w, "Internal server error", http.StatusInternalServerError)
				return
			}
			http.SetCookie(w, sessionCookie(cfg, tokenString, 86400))
		}

		// Check if this is an API request (Accept: application/json)
		if r.Header.Get("Accept") == "application/json" {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"user":    userInfo,
			})
			return
		}

		// Browser: back to the page that sent the user to login (the
		// /authorize consent page, say), or the dashboard.
		http.Redirect(w, r, httpauth.LocalRedirect(r.FormValue("next"), "/dashboard"), http.StatusSeeOther)
	}
}

// loginNext is the return-after-login path the login form carries as a
// hidden field: the ?next= that /authorize and /device put on the login
// URL, or "" when it would leave this site (CWE-601), so the form never
// round-trips a foreign URL.
func loginNext(next string) string {
	return httpauth.LocalRedirect(next, "")
}

// getUserFromCookie extracts display name from the JWT cookie.
func getUserFromCookie(r *http.Request, secretKey string) string {
	cookie, err := r.Cookie("oa_token")
	if err != nil {
		return ""
	}
	claims := parseJWTCookie(cookie.Value, secretKey)
	if claims == nil {
		return ""
	}
	if name, ok := claims["name"].(string); ok {
		return name
	}
	return ""
}

func getUserIDFromCookie(r *http.Request, secretKey string) string {
	cookie, err := r.Cookie("oa_token")
	if err != nil {
		return ""
	}
	claims := parseJWTCookie(cookie.Value, secretKey)
	if claims == nil {
		return ""
	}
	if sub, ok := claims["sub"].(string); ok {
		return sub
	}
	return ""
}

// getAuthTimeFromCookie is when the session cookie was minted, at login,
// which the ID token reports as auth_time. Zero when there is no session.
func getAuthTimeFromCookie(r *http.Request, secretKey string) time.Time {
	cookie, err := r.Cookie("oa_token")
	if err != nil {
		return time.Time{}
	}
	claims := parseJWTCookie(cookie.Value, secretKey)
	if claims == nil {
		return time.Time{}
	}
	iat, err := claims.GetIssuedAt()
	if err != nil || iat == nil {
		return time.Time{}
	}
	return iat.Time
}

func getUserEmailFromCookie(r *http.Request, secretKey string) string {
	cookie, err := r.Cookie("oa_token")
	if err != nil {
		return ""
	}
	claims := parseJWTCookie(cookie.Value, secretKey)
	if claims == nil {
		return ""
	}
	if email, ok := claims["email"].(string); ok {
		return email
	}
	return ""
}

func parseJWTCookie(tokenString, secretKey string) jwt.MapClaims {
	if secretKey == "" {
		return nil
	}
	token, err := jwt.Parse(tokenString, func(token *jwt.Token) (any, error) {
		return []byte(secretKey), nil
	}, jwt.WithValidMethods([]string{"HS256"}), jwt.WithExpirationRequired())
	if err != nil || !token.Valid {
		return nil
	}
	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return nil
	}
	// Only a browser session signs a user in here. Access tokens are signed
	// with the same secret under HS256, and one pasted into this cookie
	// must not become a login (RFC 8725 §3.11).
	if t, _ := claims["type"].(string); t != "session" {
		return nil
	}
	return claims
}

func renderTemplate(w http.ResponseWriter, name string, data any) {
	t, ok := pageTemplates[name]
	if !ok {
		log.Printf("Template not found: %s", name)
		http.Error(w, "Template not found", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := t.ExecuteTemplate(w, "layout", data); err != nil {
		log.Printf("Template error (%s): %v", name, err)
		http.Error(w, "Template error", http.StatusInternalServerError)
	}
}

// fetchSecretManagerKey attempts to load the admin API key from Google Secret Manager.
func fetchSecretManagerKey(cfg *Config) (string, error) {
	secretName := os.Getenv("ADMIN_API_KEY_SECRET")
	if secretName == "" {
		project := cfg.KeyStore.GAE.Project
		if project == "" {
			return "", fmt.Errorf("no GCP_PROJECT configured for Secret Manager lookup")
		}
		secretName = fmt.Sprintf("projects/%s/secrets/oneauth-admin-key/versions/latest", project)
	}

	ctx := context.Background()
	client, err := secretmanager.NewClient(ctx)
	if err != nil {
		return "", fmt.Errorf("failed to create Secret Manager client: %w", err)
	}
	defer client.Close()

	result, err := client.AccessSecretVersion(ctx, &secretmanagerpb.AccessSecretVersionRequest{
		Name: secretName,
	})
	if err != nil {
		return "", fmt.Errorf("failed to access secret %s: %w", secretName, err)
	}
	return string(result.Payload.Data), nil
}

// publicBaseURL is the externally-visible base URL: server.public_url when
// set (correct behind a reverse proxy and for a 0.0.0.0 bind), otherwise
// scheme://host:port. It is the AS metadata issuer and the URL DPoP proofs
// are checked against.
func publicBaseURL(cfg *Config) string {
	if cfg.Server.PublicURL != "" {
		return cfg.Server.PublicURL
	}
	scheme := "http"
	if cfg.TLS.Enabled {
		scheme = "https"
	}
	return fmt.Sprintf("%s://%s:%s", scheme, cfg.Server.Host, cfg.Server.Port)
}

// sessionCookie is the browser session cookie: HttpOnly, SameSite=Lax, and
// Secure whenever the server is reached over https (its own TLS, or an
// https public_url behind a proxy). maxAge < 0 deletes it.
func sessionCookie(cfg *Config, value string, maxAge int) *http.Cookie {
	return &http.Cookie{
		Name:     "oa_token",
		Value:    value,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   cfg.TLS.Enabled || strings.HasPrefix(publicBaseURL(cfg), "https://"),
		SameSite: http.SameSiteLaxMode,
	}
}
