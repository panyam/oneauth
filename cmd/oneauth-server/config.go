package main

import (
	"fmt"
	"github.com/panyam/oneauth/apiauth"
	"os"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Config is the top-level server configuration.
type Config struct {
	Server     ServerConfig     `yaml:"server"`
	KeyStore   KeyStoreConfig   `yaml:"keystore"`
	AppStore   AppStoreConfig   `yaml:"app_store"`
	UserStores UserStoresConfig `yaml:"user_stores"`
	JWT        JWTConfig        `yaml:"jwt"`
	AdminAuth  AdminAuthConfig  `yaml:"admin_auth"`
	TLS        TLSConfig        `yaml:"tls"`
	DeviceFlow DeviceFlowConfig `yaml:"device_flow"`
	CodeFlow   CodeFlowConfig   `yaml:"code_flow"`
	Signup     SignupConfig     `yaml:"signup"`
	DPoP       DPoPServerConfig `yaml:"dpop"`

	// FAPI2 runs the FAPI 2.0 Security Profile (OneAuthConfig.FAPI2). It
	// needs dpop.enabled, and code_flow.par.enabled when code_flow is on;
	// the server refuses to start otherwise.
	FAPI2     bool            `yaml:"fapi2"`
	RateLimit RateLimitConfig `yaml:"rate_limit"`

	// TrustedAssertionIssuers turns on the jwt-bearer and token-exchange
	// grants for JWTs from these upstream IdPs, and advertises both in
	// grant_types_supported. Empty leaves both grants off (issue 521).
	TrustedAssertionIssuers []TrustedAssertionIssuerConfig `yaml:"trusted_assertion_issuers"`

	TokenExchange TokenExchangeConfig `yaml:"token_exchange"`
}

// CodeFlowConfig toggles and configures the RFC 6749 §4.1
// Authorization Code Grant. When Enabled is false (default), /authorize
// is not mounted and the token endpoint refuses the authorization_code
// grant. Setting Enabled wires:
//
//	GET  /authorize  — consent screen (CSRF-protected)
//	POST /authorize  — approve / deny decision (CSRF-protected)
//
// AS metadata also advertises authorization_endpoint, adds "code" to
// response_types_supported, and adds "authorization_code" to
// grant_types_supported so RFC 8414 discovery exposes the capability.
//
// The mounted flow uses the cookie session for SubjectFromRequest, so
// an unauthenticated user is redirected to /auth/login with the
// original /authorize URL preserved as `next` — matching the device
// flow precedent. Consent UI rendering uses the package default
// templates; deployments wanting branded HTML pass Templates via
// MountAuthorize directly (a future config knob can surface this).
type CodeFlowConfig struct {
	// Enabled toggles the entire authorize surface on. Default false
	// — the routes are not mounted and AS metadata does not advertise
	// the endpoint or grant type.
	Enabled bool `yaml:"enabled"`

	// Expiry overrides the default 60s authorization-code lifetime.
	// Format accepts Go duration syntax (e.g. "60s", "2m"). Zero/empty
	// keeps the default.
	Expiry time.Duration `yaml:"expiry"`

	// Store backs the AuthorizationCodeStore. memory (default) is
	// fine for single-instance dev; production deployments choose fs,
	// gorm or gae. Mirrors DeviceAuthStoreConfig so operators see one
	// pattern across both grants.
	Store AuthorizationCodeStoreConfig `yaml:"store"`

	// PAR serves RFC 9126 pushed authorization requests at POST /par, on
	// the same store backend as the codes.
	PAR PARConfig `yaml:"par"`

	// JARM signs authorization responses for clients that ask with
	// response_mode=jwt (issue 411).
	JARM JARMServerConfig `yaml:"jarm"`

	// JAR accepts authorization requests sent as signed request objects
	// (issue 338).
	JAR JARServerConfig `yaml:"jar"`

	// Consent remembers each user's approvals on the same store backend as
	// the codes, so a request an earlier approval covers skips the
	// consent screen. OpenID Connect's prompt=none needs it to succeed.
	Consent ConsentConfig `yaml:"consent"`

	// PKCE says which clients must send a PKCE code_challenge: required
	// (the default, OAuth 2.1) or optional_for_confidential, which lets a
	// client registered with a confidential auth method omit it, as
	// OpenID Connect Core allows. fapi2 needs required.
	PKCE string `yaml:"pkce"`

	// OIDC turns on OpenID Connect Core: an `openid` code grant returns an
	// ID token, GET / POST /userinfo serves the user's profile claims, and
	// discovery advertises both. It needs jwt.signing_alg RS256 or ES256,
	// since ID tokens are verified against the JWKS; the server refuses to
	// start otherwise.
	OIDC bool `yaml:"oidc"`

	// PairwiseSalt turns on pairwise subject identifiers (OIDC Core §8.1,
	// issue 507): a client may register subject_type pairwise, and gets a
	// sub derived from its sector with this secret. At least 32 bytes, and
	// fixed for the server's lifetime, since changing it gives every
	// pairwise client's users new subs. Empty leaves pairwise off.
	PairwiseSalt string `yaml:"pairwise_salt"`

	// ACRValues are the authentication context classes a password login
	// at this server meets (OIDC Core §2), advertised as
	// acr_values_supported. An ID token's acr is the first of the
	// client's acr_values found here, or else the first entry. Empty
	// leaves acr out. Every ID token reports amr ["pwd"] (RFC 8176), since
	// a password is the only way to log in here.
	ACRValues []string `yaml:"acr_values"`

	// Implicit serves the OIDC implicit flow (response_type "id_token" and
	// "id_token token", tokens in the redirect's fragment) to clients that
	// register for it (issue 507). Off by default: RFC 9700 and OAuth 2.1
	// advise against it, since tokens pass through the browser's URL. It
	// needs code_flow.oidc, and fapi2 refuses it. It's what an OIDC Dynamic
	// OP must support (OIDC Core §15.2).
	Implicit bool `yaml:"implicit"`

	// ClientIDMetadataDocuments lets a client use an https URL it controls
	// as its client_id, and the server fetches the client's metadata from
	// it (issue 532, OneAuthConfig.ClientIDMetadataDocuments). MCP clients
	// use it in place of DCR. The fetch follows admin_auth's
	// allow_private_client_hosts and client_fetch_ca_file. Off by default,
	// and fapi2 refuses it.
	ClientIDMetadataDocuments bool `yaml:"client_id_metadata_documents"`
}

// SignupConfig configures the signup form.
type SignupConfig struct {
	// ProfileClaims lists the standard OIDC profile claims a user may give
	// at signup, such as name or address, for userinfo and ID tokens to
	// hand out. Empty accepts none. See localauth.SignupPolicy.ProfileClaims.
	ProfileClaims []string `yaml:"profile_claims"`
}

// ConsentConfig configures remembered consent at /authorize.
type ConsentConfig struct {
	// Remember turns it on. Off shows the consent screen on every request
	// and answers prompt=none with consent_required.
	Remember bool `yaml:"remember"`

	// Lifetime is how long an approval counts, in Go duration syntax.
	// Zero uses apiauth.DefaultConsentLifetime (30 days).
	Lifetime time.Duration `yaml:"lifetime"`
}

// PARConfig configures the pushed authorization request endpoint.
// JARMServerConfig turns on signed authorization responses (JARM). It needs
// an asymmetric jwt.signing_alg, since clients verify the responses
// against the JWKS.
//
// See: https://openid.net/specs/oauth-v2-jarm.html
type JARMServerConfig struct {
	// Enabled accepts the jwt, query.jwt, fragment.jwt and form_post.jwt
	// response modes and advertises them, with
	// authorization_signing_alg_values_supported.
	Enabled bool `yaml:"enabled"`

	// Expiry is each response's exp. Zero uses
	// apiauth.DefaultAuthorizationResponseExpiry (60s).
	Expiry time.Duration `yaml:"expiry"`
}

// JARServerConfig turns on JWT-secured authorization requests (RFC 9101):
// a client may send its authorization request as a JWT in the request
// parameter, signed with the key it registered for private_key_jwt.
//
// See: https://www.rfc-editor.org/rfc/rfc9101
type JARServerConfig struct {
	// Enabled accepts request objects at PAR and /authorize, and lets
	// clients register require_signed_request_object and
	// request_object_signing_alg.
	Enabled bool `yaml:"enabled"`

	// RequireSignedRequestObject refuses every authorization request that
	// isn't a request object, and advertises require_signed_request_object.
	RequireSignedRequestObject bool `yaml:"require_signed_request_object"`
}

type PARConfig struct {
	// Enabled mounts POST /par and advertises it.
	Enabled bool `yaml:"enabled"`

	// Required refuses authorization requests that don't come through
	// PAR, and advertises require_pushed_authorization_requests. fapi2
	// implies it.
	Required bool `yaml:"required"`
}

// AuthorizationCodeStoreConfig configures the backend for authorization
// codes, and for pushed requests when code_flow.par is on. Mirrors
// DeviceAuthStoreConfig. memory, fs, gorm and gae are all supported (issue
// 382); fs keeps compare-and-swap within one process, so replicas need
// gorm or gae.
type AuthorizationCodeStoreConfig struct {
	Type string     `yaml:"type"` // memory (default), fs, gorm, gae
	FS   FSConfig   `yaml:"fs"`
	GORM GORMConfig `yaml:"gorm"`
	GAE  GAEConfig  `yaml:"gae"`
}

// DeviceFlowConfig toggles and configures the RFC 8628 Device
// Authorization Grant. When Enabled is false (default), the device-
// flow routes are not mounted and the token endpoint refuses the
// device_code grant. Setting Enabled wires:
//
//	POST /device/authorize  — the device-side wire endpoint
//	GET  /device            — code entry form (CSRF-protected)
//	POST /device            — submit code (CSRF-protected)
//	GET  /device/approve    — consent screen (CSRF-protected)
//	POST /device/approve    — approve / deny decision (CSRF-protected)
//
// AS metadata also advertises device_authorization_endpoint and the
// grant_type so RFC 8414 discovery exposes the capability to clients.
type DeviceFlowConfig struct {
	// Enabled toggles the entire device-flow surface on. Default false
	// — the routes are not mounted and AS metadata does not advertise
	// the endpoint or grant type.
	Enabled bool `yaml:"enabled"`

	// Expiry overrides the RFC 8628 §3.4 recommended 15-minute
	// authorization window. Format accepts Go duration syntax
	// (e.g. "15m", "5m30s"). Zero/empty keeps the default.
	Expiry time.Duration `yaml:"expiry"`

	// Interval overrides the RFC 8628 §3.5 default 5-second polling
	// interval the AS advertises to the device. Zero keeps the
	// default.
	Interval int `yaml:"interval"`

	// Store backs the DeviceAuthorizationStore. memory (default) is
	// fine for single-instance dev; production deployments choose
	// fs / gorm / gae so authorizations survive restart. Mirrors the
	// AppStoreConfig / KeyStoreConfig shape so operators see one
	// pattern across all three.
	Store DeviceAuthStoreConfig `yaml:"store"`
}

// DeviceAuthStoreConfig configures the DeviceAuthorizationStore
// backend. Mirrors AppStoreConfig.
type DeviceAuthStoreConfig struct {
	Type string     `yaml:"type"` // memory (default), fs, gorm, gae
	FS   FSConfig   `yaml:"fs"`
	GORM GORMConfig `yaml:"gorm"`
	GAE  GAEConfig  `yaml:"gae"`
}

// AppStoreConfig configures the AppRegistrationStore backing AppRegistrar
// (issue 167 — closes parent 20). Mirrors KeyStoreConfig so deployments
// see consistent shape.
type AppStoreConfig struct {
	Type string     `yaml:"type"` // memory, fs, gorm, gae (defaults to memory)
	FS   FSConfig   `yaml:"fs"`
	GORM GORMConfig `yaml:"gorm"`
	GAE  GAEConfig  `yaml:"gae"`
}

// UserStoresConfig configures persistent stores for users, identities, channels, tokens.
type UserStoresConfig struct {
	Type string   `yaml:"type"` // fs, gorm (defaults to fs)
	FS   FSConfig `yaml:"fs"`
	// When type=gorm, reuses keystore.gorm config
}

// JWTConfig configures JWT signing for browser sessions and API tokens.
// KeyRotationConfig configures runtime rotation of an asymmetric signing
// key. A rotated key lives in memory: a restart goes back to
// jwt.private_key_path, or to a fresh key with ephemeral_signing_key.
type KeyRotationConfig struct {
	// Enabled serves POST /admin/signing-key/rotate, behind admin_auth.
	Enabled bool `yaml:"enabled"`
	// GracePeriod is how long the retired key stays in the JWKS and keeps
	// verifying tokens it signed, as a Go duration. Empty means 24h.
	GracePeriod string `yaml:"grace_period"`
}

type JWTConfig struct {
	SecretKey string `yaml:"secret_key"` // Secret key for signing JWTs (HS256 mode only)
	Issuer    string `yaml:"issuer"`     // JWT issuer claim

	// Audience is the `aud` of every access token this server issues, and
	// the audience its own token validation requires. Set it to the one
	// resource server the tokens are for, such as an MCP server's URL,
	// which refuses a token whose aud isn't its own (RFC 7519 §4.1.3, MCP
	// authorization spec). Empty leaves aud out (issue 495).
	Audience string `yaml:"audience"`

	// Resources are the RFC 8707 resource indicators this server issues
	// tokens for, such as the URLs of the MCP servers it fronts
	// (OneAuthConfig.AllowedResources, issue 521). A request naming one with
	// `resource` gets a token whose aud is that resource; one naming any
	// other gets invalid_target. Empty ignores `resource`, and tokens carry
	// Audience. A token exchange takes its `resource` and `audience` from this
	// list too, and when it is empty only Audience can be named.
	Resources                 []string `yaml:"resources"`
	AuthorizationDetailsTypes []string `yaml:"authorization_details_types"` // RFC 9396 supported types (advertised in AS metadata)

	// ScopesSupported populates the `scopes_supported` field in AS
	// metadata (RFC 8414 §2 / OIDC Discovery 1.0 §3). Empty falls back
	// to a default that satisfies the OIDF discovery check
	// CheckDiscEndpointScopesSupportedContainsOpenId.
	ScopesSupported []string `yaml:"scopes_supported"`

	// ClaimsSupported populates the `claims_supported` field in AS
	// metadata (OIDC Discovery 1.0 §3). Empty falls back to the
	// claims this AS actually emits in bearer tokens.
	ClaimsSupported []string `yaml:"claims_supported"`

	// SigningAlg controls how access tokens are signed. Defaults to HS256
	// (uses SecretKey). Set to "RS256", "PS256" or "ES256" for asymmetric
	// signing — the public half is exposed via JWKS so remote resource
	// servers can validate without a shared secret. See issue 184. fapi2
	// requires ES256 or PS256 (FAPI 2.0 §5.4.1, issue 330).
	SigningAlg string `yaml:"signing_alg"`

	// PrivateKeyPath is the path to a PEM-encoded private key (RSA / EC)
	// used for asymmetric signing. Required for RS256/PS256/ES256 in production.
	PrivateKeyPath string `yaml:"private_key_path"`

	// EphemeralSigningKey, when true with SigningAlg=RS256/PS256/ES256 and no
	// PrivateKeyPath, generates a fresh keypair for that algorithm (RSA-2048
	// or P-256) on each startup. Tokens issued under one instance are
	// invalid after a restart (kid changes, JWKS rotates). This is a
	// **test / dev only** convenience — production deployments must set
	// PrivateKeyPath. The flag is explicit (rather than implicit fallback)
	// so misconfiguration fails loudly: "set private_key_path or
	// ephemeral_signing_key".
	EphemeralSigningKey bool `yaml:"ephemeral_signing_key"`

	// DisableRefreshTokenRotation keeps a refresh token in use across
	// refreshes (OneAuthConfig.DisableRefreshTokenRotation). FAPI 2.0
	// §5.3.2.1 asks for this; the default rotates, with reuse detection.
	DisableRefreshTokenRotation bool `yaml:"disable_refresh_token_rotation"`

	// KeyRotation turns on POST /admin/signing-key/rotate (issue 507).
	KeyRotation KeyRotationConfig `yaml:"key_rotation"`
}

type ServerConfig struct {
	Port string `yaml:"port"`
	Host string `yaml:"host"`
	// PublicURL is the externally-visible base URL clients use to reach
	// this server (e.g., "http://localhost:8181" or "https://auth.example").
	// Used for the OIDC `iss` claim and the RFC 8414 metadata document.
	// When empty, falls back to scheme://host:port — fine for dev where
	// host is loopback, but unreliable when host is 0.0.0.0 (bind-all),
	// behind a reverse proxy, or otherwise differs from the public URL.
	// See issue 184.
	PublicURL string `yaml:"public_url"`

	// TrustedProxies lists the reverse proxies (CIDRs or addresses) whose
	// X-Forwarded-For is believed for rate-limit keys. Empty uses the TCP
	// peer, which is right when nothing sits in front of the server.
	TrustedProxies []string `yaml:"trusted_proxies"`

	// AllowInsecureHTTP lets the server run with a plain-http public URL
	// on a non-loopback host. Without it startup refuses, since every
	// credential would cross the network in cleartext. For private
	// networks only (docker-compose service names, a lab).
	AllowInsecureHTTP bool `yaml:"allow_insecure_http"`
}

type KeyStoreConfig struct {
	Type      string     `yaml:"type"` // memory, gorm, fs, gae
	GORM      GORMConfig `yaml:"gorm"`
	FS        FSConfig   `yaml:"fs"`
	GAE       GAEConfig  `yaml:"gae"`
	MasterKey string     `yaml:"master_key"` // 64-char hex key for AES-256-GCM encryption of HS256 secrets at rest

	// MigrateLegacy encrypts, at startup, secrets stored before master_key
	// was set (or by an older oneauth). Without it those records fail to
	// resolve, since a plaintext secret in an encrypted store could have
	// been planted. Set it for the first start after turning encryption
	// on, then remove it.
	MigrateLegacy bool `yaml:"migrate_legacy"`
}

type GORMConfig struct {
	Driver string `yaml:"driver"` // postgres, sqlite, mysql
	DSN    string `yaml:"dsn"`
}

type FSConfig struct {
	Path string `yaml:"path"`
}

type GAEConfig struct {
	Project   string `yaml:"project"`
	Namespace string `yaml:"namespace"`
}

type AdminAuthConfig struct {
	Type   string       `yaml:"type"` // api-key, or none with allow_open
	APIKey APIKeyConfig `yaml:"api_key"`

	// AllowOpen acknowledges type: none, which leaves app registration
	// and the admin API open to anyone who can reach the server. Without
	// it, type: none refuses to start.
	AllowOpen bool `yaml:"allow_open"`

	// DCRInitialAccessTokens, when set, also admit RFC 7591 registration
	// (POST /apps/dcr) to clients that send one as a Bearer token (RFC 7591
	// §3), without the admin key. Each must be at least 32 bytes. List the
	// new token beside the old one to rotate.
	DCRInitialAccessTokens []string `yaml:"dcr_initial_access_tokens"`

	// AllowPrivateClientHosts lets a client register a jwks_uri on a
	// loopback or private address, and lets the server fetch it. For test
	// harnesses only (the OIDF harness resolves to 127.0.0.1): in
	// production it would let any client make the server send requests
	// into its own network (CWE-918).
	AllowPrivateClientHosts bool `yaml:"allow_private_client_hosts"`

	// ClientFetchCAFile is a PEM file of extra CAs to trust when fetching a
	// client's jwks_uri, beside the system roots. For a test harness with a
	// self-signed certificate. Empty trusts only the system roots.
	ClientFetchCAFile string `yaml:"client_fetch_ca_file"`
}

type APIKeyConfig struct {
	Key string `yaml:"key"`
}

type TLSConfig struct {
	Enabled bool   `yaml:"enabled"`
	Cert    string `yaml:"cert"`
	Key     string `yaml:"key"`
}

// envVarPattern matches ${VAR_NAME} for environment variable substitution.
var envVarPattern = regexp.MustCompile(`\$\{([^}]+)\}`)

// expandEnvVars replaces ${VAR_NAME} patterns with environment variable values.
func expandEnvVars(data []byte) []byte {
	return envVarPattern.ReplaceAllFunc(data, func(match []byte) []byte {
		varName := string(match[2 : len(match)-1]) // strip ${ and }

		// Support ${VAR:-default} syntax
		parts := strings.SplitN(varName, ":-", 2)
		val := os.Getenv(parts[0])
		if val == "" && len(parts) == 2 {
			val = parts[1]
		}
		return []byte(val)
	})
}

// LoadConfig reads and parses a YAML config file with env var substitution.
// If the config file doesn't exist, falls back to pure environment variable configuration.
func LoadConfig(path string) (*Config, error) {
	var cfg Config

	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			// No config file — build config entirely from env vars
			cfg = configFromEnv()
		} else {
			return nil, fmt.Errorf("failed to read config file %s: %w", path, err)
		}
	} else {
		data = expandEnvVars(data)
		if err := yaml.Unmarshal(data, &cfg); err != nil {
			return nil, fmt.Errorf("failed to parse config file %s: %w", path, err)
		}
	}

	// Defaults
	if cfg.Server.Port == "" {
		cfg.Server.Port = "8080"
	}
	if cfg.Server.Host == "" {
		cfg.Server.Host = "0.0.0.0"
	}
	if cfg.KeyStore.Type == "" {
		cfg.KeyStore.Type = "memory"
	}
	if cfg.AppStore.Type == "" {
		cfg.AppStore.Type = "memory"
	}
	if cfg.UserStores.Type == "" {
		cfg.UserStores.Type = "fs"
	}
	if cfg.UserStores.FS.Path == "" {
		cfg.UserStores.FS.Path = "./data/server"
	}
	// The issuer is the public URL unless set: RFC 8414 §3.3 has the
	// tokens' iss match the metadata issuer, which is the public URL.
	if cfg.JWT.Issuer == "" {
		cfg.JWT.Issuer = publicBaseURL(&cfg)
	}
	if len(cfg.JWT.ScopesSupported) == 0 {
		cfg.JWT.ScopesSupported = defaultScopesSupported()
		if cfg.CodeFlow.OIDC {
			cfg.JWT.ScopesSupported = append(cfg.JWT.ScopesSupported, "address", "phone")
		}
	}
	if len(cfg.JWT.ClaimsSupported) == 0 {
		cfg.JWT.ClaimsSupported = defaultClaimsSupported()
		if cfg.CodeFlow.Enabled && cfg.CodeFlow.OIDC {
			cfg.JWT.ClaimsSupported = append(cfg.JWT.ClaimsSupported, oidcClaimsSupported()...)
		}
	}
	if cfg.DeviceFlow.Enabled && cfg.DeviceFlow.Store.Type == "" {
		cfg.DeviceFlow.Store.Type = "memory"
	}
	if cfg.CodeFlow.Enabled && cfg.CodeFlow.Store.Type == "" {
		cfg.CodeFlow.Store.Type = "memory"
	}
	if s := cfg.CodeFlow.PairwiseSalt; s != "" && len(s) < apiauth.MinPairwiseSaltLen {
		return nil, fmt.Errorf("code_flow.pairwise_salt must be at least %d bytes", apiauth.MinPairwiseSaltLen)
	}

	return &cfg, nil
}

// defaultScopesSupported returns the default `scopes_supported` advertised
// in AS metadata when the deployment does not override the list. Includes
// `openid` so the OIDF discovery check
// CheckDiscEndpointScopesSupportedContainsOpenId passes; the rest are the
// scopes the reference deployment exercises in examples and tests.
func defaultScopesSupported() []string {
	return []string{"openid", "profile", "email", "read", "write", "offline"}
}

// defaultClaimsSupported returns the default `claims_supported` advertised
// in AS metadata: the claims OneAuth's access tokens emit. With
// code_flow.oidc on, oidcClaimsSupported is added.
func defaultClaimsSupported() []string {
	return []string{"sub", "iss", "aud", "exp", "iat", "jti", "scope", "client_id"}
}

// oidcClaimsSupported lists the ID token and userinfo claims the server
// adds under code_flow.oidc: the ones every ID token can carry, and the
// profile claims localauth.ProfileClaims maps, including the standard
// profile claims a user can give at signup (signup.profile_claims).
func oidcClaimsSupported() []string {
	return []string{"nonce", "auth_time", "at_hash", "acr", "amr", "preferred_username", "email", "email_verified", "phone_number", "phone_number_verified",
		"name", "given_name", "family_name", "middle_name", "nickname", "profile", "picture", "website",
		"gender", "birthdate", "zoneinfo", "locale", "address"}
}

// configFromEnv builds a Config purely from environment variables.
// Used when no config file is present (e.g., GAE deployments).
func configFromEnv() Config {
	return Config{
		Server: ServerConfig{
			Port:              os.Getenv("PORT"),
			Host:              os.Getenv("HOST"),
			PublicURL:         os.Getenv("PUBLIC_URL"),
			TrustedProxies:    splitList(os.Getenv("TRUSTED_PROXIES")),
			AllowInsecureHTTP: os.Getenv("ALLOW_INSECURE_HTTP") == "true",
		},
		KeyStore: KeyStoreConfig{
			Type:          os.Getenv("KEYSTORE_TYPE"),
			MasterKey:     os.Getenv("ONEAUTH_MASTER_KEY"),
			MigrateLegacy: os.Getenv("KEYSTORE_MIGRATE_LEGACY") == "true",
			GORM: GORMConfig{
				Driver: os.Getenv("GORM_DRIVER"),
				DSN:    os.Getenv("DATABASE_URL"),
			},
			FS: FSConfig{
				Path: os.Getenv("KEYSTORE_PATH"),
			},
			GAE: GAEConfig{
				Project:   os.Getenv("GCP_PROJECT"),
				Namespace: os.Getenv("GAE_NAMESPACE"),
			},
		},
		AppStore: AppStoreConfig{
			Type: os.Getenv("APP_STORE_TYPE"),
			FS: FSConfig{
				Path: os.Getenv("APP_STORE_PATH"),
			},
			GORM: GORMConfig{
				Driver: os.Getenv("APP_STORE_GORM_DRIVER"),
				DSN:    os.Getenv("APP_STORE_DATABASE_URL"),
			},
		},
		AdminAuth: AdminAuthConfig{
			Type:                   os.Getenv("ADMIN_AUTH_TYPE"),
			AllowOpen:              os.Getenv("ADMIN_AUTH_ALLOW_OPEN") == "true",
			DCRInitialAccessTokens: splitList(os.Getenv("DCR_INITIAL_ACCESS_TOKENS")),
			APIKey: APIKeyConfig{
				Key: os.Getenv("ADMIN_API_KEY"),
			},
		},
		UserStores: UserStoresConfig{
			Type: os.Getenv("USER_STORES_TYPE"),
			FS: FSConfig{
				Path: os.Getenv("USER_STORES_PATH"),
			},
		},
		JWT: JWTConfig{
			SecretKey: os.Getenv("JWT_SECRET_KEY"),
			Issuer:    os.Getenv("JWT_ISSUER"),
		},
	}
}

// splitList splits a comma-separated env value, dropping empty entries.
func splitList(v string) []string {
	var out []string
	for _, part := range strings.Split(v, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}
