// Package entra gets Microsoft Entra ID access tokens for an app or a host identity, to call an
// API that trusts Entra, such as Microsoft Graph, Azure Storage or the Databricks Unity AI
// Gateway (issue 613).
//
// Say a service runs on AKS with a workload identity and calls a Databricks gateway. It builds
// one Source:
//
//	src, err := entra.New(entra.Config{
//		Kind:           entra.WorkloadIdentity,
//		TenantID:       os.Getenv("AZURE_TENANT_ID"),
//		ClientID:       os.Getenv("AZURE_CLIENT_ID"),
//		FederatedToken: outbound.MustParseSecretRef("file:" + os.Getenv("AZURE_FEDERATED_TOKEN_FILE")),
//		Resource:       entra.DatabricksResource,
//	})
//
// Each Token call returns the cached token, or fetches one when none is cached or the cached one
// is within the refresh window of expiry.
//
// A Config may come from a stored record, so it holds only what says who signs in. The managed
// identity and identity endpoint URLs come from Options, which the code building the Source
// passes. So a record can't send the host's identity token to another server.
package entra

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" // #nosec G505 -- Entra names a certificate by its SHA-1 thumbprint in the x5t header
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/panyam/oneauth/outbound"
	"golang.org/x/oauth2"
)

const (
	// DefaultAuthority is the Entra authority host for public Azure. Config.Authority overrides
	// it, for a national cloud or a test's fake.
	DefaultAuthority = "https://login.microsoftonline.com"

	// DefaultManagedIdentityURL is the Azure Instance Metadata Service's token endpoint, which a
	// VM, a scale set or an AKS node answers for its managed identity. WithManagedIdentityURL
	// overrides it.
	DefaultManagedIdentityURL = "http://169.254.169.254/metadata/identity/oauth2/token"

	// GraphResource is Microsoft Graph.
	GraphResource = "https://graph.microsoft.com"

	// DatabricksResource is the application ID of Azure Databricks, which its APIs and the Unity
	// AI Gateway take tokens for.
	DatabricksResource = "2ff814a6-3304-4ab8-85cb-cd0e6f879c1d"

	// DefaultRefreshBefore is how long before expiry a cached token is replaced. Entra's tokens
	// live 60 to 90 minutes.
	DefaultRefreshBefore = 5 * time.Minute

	clientAssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

	// assertionLife is how long a client assertion is good for. Entra refuses one that lives
	// longer than ten minutes.
	assertionLife = 5 * time.Minute
)

// ErrInvalidConfig is wrapped by New for a Config it can't build a Source from. The message names
// the field, never its value.
var ErrInvalidConfig = errors.New("entra: invalid config")

// Kind says how a Source proves who it is.
type Kind string

const (
	// ClientSecret sends an app registration's client secret.
	ClientSecret Kind = "secret"

	// Certificate signs a client assertion (RFC 7523) with the certificate's private key, and
	// names the certificate in the assertion's x5t header.
	Certificate Kind = "certificate"

	// ManagedIdentity asks the Azure host's identity endpoint, IMDS by default, for a token. A
	// ClientID picks a user-assigned identity, and an empty one the system-assigned identity.
	ManagedIdentity Kind = "managed-identity"

	// WorkloadIdentity sends a Kubernetes service account token as the client assertion, as AKS
	// workload identity does. The cluster rotates the token file, so it is read on each fetch.
	WorkloadIdentity Kind = "workload-identity"
)

// Config says who a Source signs in as, and which API the tokens are for. Every field may come
// from a stored record.
type Config struct {
	Kind Kind

	// Authority is the Entra authority host. Empty means DefaultAuthority. It must be https,
	// except on a loopback host for a test's fake. A managed identity refuses it, since its endpoint
	// comes from an Option.
	Authority string

	// TenantID is the Entra tenant, as a GUID or a domain such as contoso.onmicrosoft.com. Every
	// kind but ManagedIdentity needs it.
	TenantID string

	// ClientID is the app registration's application ID. A ManagedIdentity uses it to pick a
	// user-assigned identity, and leaves it empty for the system-assigned one.
	ClientID string

	// Resource is the API the tokens are for, such as GraphResource or DatabricksResource. The
	// token request asks for its "/.default" scope, which is every permission an admin granted
	// the app for it.
	Resource string

	// ClientSecret is the ClientSecret kind's secret.
	ClientSecret string

	// CertificateKeyPEM and CertificatePEM are the Certificate kind's RSA private key and its
	// certificate, as PEM. New checks that they belong together.
	CertificateKeyPEM []byte
	CertificatePEM    []byte

	// FederatedToken is where the WorkloadIdentity kind's service account token is, as a
	// "file:" reference, such as the path in AZURE_FEDERATED_TOKEN_FILE.
	FederatedToken outbound.SecretRef
}

// Option sets what belongs to the code building a Source rather than to its Config.
type Option func(*options)

type options struct {
	client        *http.Client
	miURL         string
	idURL         string
	idHeader      string
	refreshBefore time.Duration
	now           func() time.Time
}

// WithHTTPClient sets the client token requests go through. Nil means http.DefaultClient. Token
// has no context, so set a Timeout here.
func WithHTTPClient(c *http.Client) Option { return func(o *options) { o.client = c } }

// WithManagedIdentityURL points a ManagedIdentity source at another endpoint than
// DefaultManagedIdentityURL, such as a test's fake.
func WithManagedIdentityURL(u string) Option { return func(o *options) { o.miURL = u } }

// WithIdentityEndpoint points a ManagedIdentity source at an App Service or Container Apps
// identity endpoint, in place of IMDS. Such a host sets the endpoint in IDENTITY_ENDPOINT and the
// secret header in IDENTITY_HEADER:
//
//	entra.WithIdentityEndpoint(os.Getenv("IDENTITY_ENDPOINT"), os.Getenv("IDENTITY_HEADER"))
//
// The source sends the header as X-IDENTITY-HEADER on each token request. An empty endpoint
// leaves IMDS in place.
func WithIdentityEndpoint(endpoint, header string) Option {
	return func(o *options) { o.idURL, o.idHeader = endpoint, header }
}

// WithRefreshBefore overrides DefaultRefreshBefore.
func WithRefreshBefore(d time.Duration) Option { return func(o *options) { o.refreshBefore = d } }

// WithNow overrides time.Now, for tests.
func WithNow(now func() time.Time) Option { return func(o *options) { o.now = now } }

// Source is an oauth2.TokenSource of Entra access tokens for one Config. It caches the token and
// fetches a new one within the refresh window of expiry. Concurrent callers share one fetch. Safe
// for concurrent use.
type Source struct {
	cfg  Config
	opts options

	key crypto.Signer
	x5t string

	mu      sync.Mutex
	cached  *oauth2.Token
	fetched time.Time
}

// New checks cfg and builds a Source. It reads the certificate, but contacts no endpoint, so a
// wrong secret shows on the first Token call. A Config it can't use wraps ErrInvalidConfig.
func New(cfg Config, opts ...Option) (*Source, error) {
	s := &Source{cfg: cfg}
	for _, o := range opts {
		o(&s.opts)
	}
	if err := s.check(); err != nil {
		return nil, err
	}
	return s, nil
}

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrInvalidConfig}, args...)...)
}

func (s *Source) check() error {
	c := s.cfg
	if c.Resource == "" {
		return invalid("resource is required")
	}
	if c.Kind == ManagedIdentity {
		if c.Authority != "" || c.TenantID != "" || c.ClientSecret != "" || len(c.CertificateKeyPEM) > 0 || len(c.CertificatePEM) > 0 || !c.FederatedToken.IsZero() {
			return invalid("a managed identity takes only a client ID and a resource")
		}
		return nil
	}
	if c.TenantID == "" || c.ClientID == "" {
		return invalid("tenant ID and client ID are required")
	}
	if err := checkAuthority(c.Authority); err != nil {
		return err
	}
	switch c.Kind {
	case ClientSecret:
		if c.ClientSecret == "" {
			return invalid("client secret is required")
		}
	case Certificate:
		key, x5t, err := ParseCertificate(c.CertificateKeyPEM, c.CertificatePEM)
		if err != nil {
			return err
		}
		s.key, s.x5t = key, x5t
	case WorkloadIdentity:
		if !strings.HasPrefix(c.FederatedToken.String(), "file:") {
			return invalid("federated token must be a file: reference")
		}
	default:
		return invalid("unknown kind %q", c.Kind)
	}
	return nil
}

// checkAuthority refuses a plain-http authority anywhere but a loopback host, since the token
// request carries the client secret or assertion.
func checkAuthority(a string) error {
	if a == "" {
		return nil
	}
	u, err := url.Parse(a)
	if err != nil || u.Host == "" {
		return invalid("authority is not a URL")
	}
	if u.Scheme == "https" {
		return nil
	}
	if u.Scheme == "http" {
		host := u.Hostname()
		if ip := net.ParseIP(host); host == "localhost" || (ip != nil && ip.IsLoopback()) {
			return nil
		}
	}
	return invalid("authority must be https")
}

// ParseCertificate reads a PEM RSA private key and a PEM certificate, checks that they belong
// together, and returns the key with the certificate's x5t: the unpadded base64url SHA-1 of its
// DER. Entra checks certificate assertions with RS256, so the key must be RSA. Errors wrap
// ErrInvalidConfig.
func ParseCertificate(keyPEM, certPEM []byte) (crypto.Signer, string, error) {
	cb, _ := pem.Decode(certPEM)
	if cb == nil || cb.Type != "CERTIFICATE" {
		return nil, "", invalid("no PEM certificate")
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, "", invalid("certificate: %v", err)
	}
	kb, _ := pem.Decode(keyPEM)
	if kb == nil {
		return nil, "", invalid("no PEM private key")
	}
	var key any
	switch kb.Type {
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(kb.Bytes)
	default:
		key, err = x509.ParsePKCS8PrivateKey(kb.Bytes)
	}
	if err != nil {
		return nil, "", invalid("private key: %v", err)
	}
	signer, ok := key.(*rsa.PrivateKey)
	if !ok {
		return nil, "", invalid("the private key must be RSA")
	}
	if !signer.PublicKey.Equal(cert.PublicKey) {
		return nil, "", invalid("the private key doesn't match the certificate")
	}
	sum := sha1.Sum(cert.Raw) // #nosec G401 -- the thumbprint format Entra's x5t header uses
	return signer, base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// ForResource returns a Source that signs in the same way for another resource, with a cache of
// its own. Say one workload identity reads a SharePoint drive through Graph and a Blob container
// through Azure Storage. It needs a token for each.
func (s *Source) ForResource(resource string) *Source {
	cp := &Source{cfg: s.cfg, opts: s.opts, key: s.key, x5t: s.x5t}
	cp.cfg.Resource = resource
	return cp
}

// Token returns the cached token, or fetches a new one when none is cached or the cached one is
// within the refresh window of expiry. The returned Expiry is the refresh window ahead of Entra's,
// so an oauth2.ReuseTokenSource in front keeps the same margin. Entra's own expiry is in
// Extra("expires_at").
func (s *Source) Token() (*oauth2.Token, error) {
	return s.TokenContext(context.Background())
}

// TokenContext is Token with a context for the token request. Callers waiting on another
// caller's fetch wait for it under that caller's context.
func (s *Source) TokenContext(ctx context.Context) (*oauth2.Token, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cached != nil && s.now().Before(s.cached.Expiry.Add(-s.window())) {
		return s.copyCached(), nil
	}
	tok, err := s.fetch(ctx)
	if err != nil {
		return nil, err
	}
	if tok.Expiry.IsZero() {
		// Without an expiry there is no telling when to refresh, so nothing is cached.
		return tok, nil
	}
	s.cached, s.fetched = tok, s.now()
	return s.copyCached(), nil
}

// Invalidate drops the cached token, so the next Token call fetches a new one. Call it when an
// API answers 401 with a token that should still be live.
func (s *Source) Invalidate() {
	s.mu.Lock()
	s.cached = nil
	s.mu.Unlock()
}

// window is the refresh window: RefreshBefore, or half the token's lifetime when that is shorter,
// so a short-lived token is still reused.
func (s *Source) window() time.Duration {
	w := s.opts.refreshBefore
	if w <= 0 {
		w = DefaultRefreshBefore
	}
	if life := s.cached.Expiry.Sub(s.fetched); life/2 < w {
		w = life / 2
	}
	return w
}

func (s *Source) copyCached() *oauth2.Token {
	t := *s.cached
	t.Expiry = s.cached.Expiry.Add(-s.window())
	return t.WithExtra(map[string]any{"expires_at": s.cached.Expiry})
}

func (s *Source) now() time.Time {
	if s.opts.now != nil {
		return s.opts.now()
	}
	return time.Now()
}

func (s *Source) httpClient() *http.Client {
	if s.opts.client != nil {
		return s.opts.client
	}
	return http.DefaultClient
}

func (s *Source) tokenURL() string {
	a := DefaultAuthority
	if s.cfg.Authority != "" {
		a = strings.TrimRight(s.cfg.Authority, "/")
	}
	return a + "/" + url.PathEscape(s.cfg.TenantID) + "/oauth2/v2.0/token"
}

func (s *Source) fetch(ctx context.Context) (*oauth2.Token, error) {
	if s.cfg.Kind == ManagedIdentity {
		return s.managedIdentity(ctx)
	}
	form := url.Values{
		"grant_type": {"client_credentials"},
		"client_id":  {s.cfg.ClientID},
		"scope":      {strings.TrimSuffix(s.cfg.Resource, "/") + "/.default"},
	}
	tokenURL := s.tokenURL()
	switch s.cfg.Kind {
	case WorkloadIdentity:
		a, err := s.cfg.FederatedToken.Resolve()
		if err != nil {
			return nil, fmt.Errorf("entra: federated token: %w", err)
		}
		form.Set("client_assertion_type", clientAssertionType)
		form.Set("client_assertion", strings.TrimSpace(a))
	case Certificate:
		a, err := s.assertion(tokenURL)
		if err != nil {
			return nil, err
		}
		form.Set("client_assertion_type", clientAssertionType)
		form.Set("client_assertion", a)
	default:
		form.Set("client_secret", s.cfg.ClientSecret)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return s.do(req)
}

// assertion signs a client assertion for aud, the token endpoint, as RFC 7523 and Entra's
// certificate credential docs describe: iss and sub are the client ID, jti is fresh each time,
// and the x5t header names the certificate.
func (s *Source) assertion(aud string) (string, error) {
	jti := make([]byte, 16)
	if _, err := rand.Read(jti); err != nil {
		return "", err
	}
	now := time.Now()
	claims := jwt.RegisteredClaims{
		Issuer:    s.cfg.ClientID,
		Subject:   s.cfg.ClientID,
		Audience:  jwt.ClaimStrings{aud},
		ID:        hex.EncodeToString(jti),
		IssuedAt:  jwt.NewNumericDate(now),
		NotBefore: jwt.NewNumericDate(now),
		ExpiresAt: jwt.NewNumericDate(now.Add(assertionLife)),
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	tok.Header["x5t"] = s.x5t
	return tok.SignedString(s.key)
}

// managedIdentity asks the host's identity endpoint for a token for the resource. IMDS answers
// only a request with "Metadata: true", which a forwarded browser request can't carry. An App
// Service identity endpoint wants its secret header and a newer api-version instead.
func (s *Source) managedIdentity(ctx context.Context) (*oauth2.Token, error) {
	endpoint, header := s.opts.miURL, ""
	if s.opts.idURL != "" {
		endpoint, header = s.opts.idURL, s.opts.idHeader
	}
	if endpoint == "" {
		endpoint = DefaultManagedIdentityURL
	}
	q := url.Values{"api-version": {"2018-02-01"}, "resource": {s.cfg.Resource}}
	if header != "" {
		q.Set("api-version", "2019-08-01")
	}
	if s.cfg.ClientID != "" {
		q.Set("client_id", s.cfg.ClientID)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint+"?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	if header != "" {
		req.Header.Set("X-IDENTITY-HEADER", header)
	} else {
		req.Header.Set("Metadata", "true")
	}
	return s.do(req)
}

// do sends a token request and reads an Entra, IMDS or App Service token answer. IMDS sends
// expires_in as a string, and the v2 endpoint as a number, so both are read. App Service sends
// only expires_on, an epoch time, which is read when expires_in is missing.
func (s *Source) do(req *http.Request) (*oauth2.Token, error) {
	resp, err := s.httpClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("entra: token request: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("entra: token response: %w", err)
	}
	var out struct {
		AccessToken string          `json:"access_token"`
		TokenType   string          `json:"token_type"`
		ExpiresIn   json.RawMessage `json:"expires_in"`
		ExpiresOn   json.RawMessage `json:"expires_on"`
		Error       string          `json:"error"`
		Description string          `json:"error_description"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("entra: token response: status %d, not JSON", resp.StatusCode)
	}
	if resp.StatusCode/100 != 2 || out.AccessToken == "" {
		return nil, fmt.Errorf("entra: token response: status %d: %s %s", resp.StatusCode, out.Error, firstLine(out.Description))
	}
	tok := &oauth2.Token{AccessToken: out.AccessToken, TokenType: out.TokenType}
	if secs, err := strconv.ParseInt(strings.Trim(string(out.ExpiresIn), `"`), 10, 64); err == nil && secs > 0 {
		tok.Expiry = s.now().Add(time.Duration(secs) * time.Second)
	} else if on, err := strconv.ParseInt(strings.Trim(string(out.ExpiresOn), `"`), 10, 64); err == nil && on > 0 {
		tok.Expiry = time.Unix(on, 0)
	}
	return tok, nil
}

// firstLine keeps an Entra error description to its first line, which names the error code
// without the trace and correlation IDs that follow.
func firstLine(s string) string {
	line, _, _ := strings.Cut(s, "\n")
	return strings.TrimSpace(line)
}

var _ oauth2.TokenSource = (*Source)(nil)
