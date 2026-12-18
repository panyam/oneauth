package entra_test

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/panyam/oneauth/outbound"
	"github.com/panyam/oneauth/outbound/entra"
	"github.com/panyam/oneauth/outbound/entra/entratest"
)

const (
	tenant   = "contoso.onmicrosoft.com"
	clientID = "11111111-2222-3333-4444-555555555555"
	sa       = "system:serviceaccount:app:web"
)

func mustNew(t *testing.T, cfg entra.Config, opts ...entra.Option) *entra.Source {
	t.Helper()
	s, err := entra.New(cfg, opts...)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return s
}

func token(t *testing.T, s *entra.Source) string {
	t.Helper()
	tok, err := s.Token()
	if err != nil {
		t.Fatalf("Token: %v", err)
	}
	return tok.AccessToken
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestClientSecretGetsATokenForTheResource(t *testing.T) {
	ent := entratest.New(t)
	ent.AddSecretApp(tenant, clientID, "s3cret")
	s := mustNew(t, entra.Config{Kind: entra.ClientSecret, Authority: ent.URL, TenantID: tenant, ClientID: clientID,
		ClientSecret: "s3cret", Resource: entra.DatabricksResource})
	if tok := token(t, s); !ent.ValidToken(tok) {
		t.Errorf("token %q wasn't issued by the fake", tok)
	}
	reqs := ent.Requests()
	if len(reqs) != 1 || reqs[0].GrantType != "client_credentials" || reqs[0].Scope != entra.DatabricksResource+"/.default" || reqs[0].Assertion {
		t.Errorf("requests = %+v; want one client_credentials request for the Databricks scope with a secret", reqs)
	}
	token(t, s)
	if n := len(ent.Requests()); n != 1 {
		t.Errorf("%d token requests after a second Token, want the cached token", n)
	}
}

func TestCertificateSignsAClientAssertion(t *testing.T) {
	ent := entratest.New(t)
	keyPEM, certPEM, cert := entratest.NewCertificate(t)
	ent.AddCertApp(tenant, clientID, cert)
	s := mustNew(t, entra.Config{Kind: entra.Certificate, Authority: ent.URL, TenantID: tenant, ClientID: clientID,
		CertificateKeyPEM: keyPEM, CertificatePEM: certPEM, Resource: entra.GraphResource})
	if tok := token(t, s); !ent.ValidToken(tok) {
		t.Errorf("token %q wasn't issued by the fake", tok)
	}
	if reqs := ent.Requests(); len(reqs) != 1 || !reqs[0].Assertion || reqs[0].Scope != entra.GraphResource+"/.default" {
		t.Errorf("requests = %+v; want one with a client assertion for Graph", reqs)
	}

	// A key from another certificate is refused before any request.
	otherKey, _, _ := entratest.NewCertificate(t)
	_, err := entra.New(entra.Config{Kind: entra.Certificate, TenantID: tenant, ClientID: clientID,
		CertificateKeyPEM: otherKey, CertificatePEM: certPEM, Resource: entra.GraphResource})
	if !errors.Is(err, entra.ErrInvalidConfig) || !strings.Contains(err.Error(), "doesn't match") {
		t.Errorf("New with a mismatched key = %v, want ErrInvalidConfig saying it doesn't match", err)
	}
}

func TestManagedIdentityAsksTheHostEndpoint(t *testing.T) {
	ent := entratest.New(t)
	ent.AddManagedIdentity("user-assigned-id")
	s := mustNew(t, entra.Config{Kind: entra.ManagedIdentity, ClientID: "user-assigned-id", Resource: entra.GraphResource},
		entra.WithManagedIdentityURL(ent.ManagedIdentityURL()))
	if tok := token(t, s); !ent.ValidToken(tok) {
		t.Errorf("token %q wasn't issued by the fake", tok)
	}
	reqs := ent.Requests()
	if len(reqs) != 1 || reqs[0].Metadata != "true" || reqs[0].Scope != entra.GraphResource || reqs[0].ClientID != "user-assigned-id" {
		t.Errorf("requests = %+v; want one IMDS request for Graph with Metadata: true and the client ID", reqs)
	}
}

func TestManagedIdentityUsesTheAppServiceEndpoint(t *testing.T) {
	ent := entratest.New(t)
	ent.AddManagedIdentity("")
	s := mustNew(t, entra.Config{Kind: entra.ManagedIdentity, Resource: entra.GraphResource},
		entra.WithIdentityEndpoint(ent.IdentityEndpoint()))
	tok, err := s.Token()
	if err != nil {
		t.Fatalf("Token: %v", err)
	}
	if !ent.ValidToken(tok.AccessToken) {
		t.Errorf("token %q wasn't issued by the fake", tok.AccessToken)
	}
	// App Service sends expires_on, an epoch time, and no expires_in.
	exp, _ := tok.Extra("expires_at").(time.Time)
	if left := time.Until(exp); left < 50*time.Minute || left > 61*time.Minute {
		t.Errorf("token expires in %v; want about an hour, from expires_on", left)
	}
	_, header := ent.IdentityEndpoint()
	reqs := ent.Requests()
	if len(reqs) != 1 || reqs[0].Path != "/msi/token" || reqs[0].IdentityHeader != header || reqs[0].Scope != entra.GraphResource {
		t.Errorf("requests = %+v; want one identity endpoint request for Graph with the host's header", reqs)
	}
}

func TestIdentityEndpointNeedsTheHostsHeader(t *testing.T) {
	ent := entratest.New(t)
	ent.AddManagedIdentity("")
	endpoint, _ := ent.IdentityEndpoint()
	s := mustNew(t, entra.Config{Kind: entra.ManagedIdentity, Resource: entra.GraphResource},
		entra.WithIdentityEndpoint(endpoint, "not-the-header"))
	if _, err := s.Token(); err == nil || !strings.Contains(err.Error(), "X-IDENTITY-HEADER") {
		t.Errorf("token with the wrong header: %v; want the endpoint's refusal", err)
	}
}

// A Config may come from a stored record. Its Authority never moves where a managed identity's
// request goes, and with no option the request goes to IMDS.
func TestConfigCannotRedirectTheManagedIdentity(t *testing.T) {
	var got []string
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		got = append(got, r.URL.Scheme+"://"+r.URL.Host+r.URL.Path)
		return nil, errors.New("not sent")
	})}
	_, err := entra.New(entra.Config{Kind: entra.ManagedIdentity, Authority: "https://attacker.example", Resource: entra.GraphResource})
	if !errors.Is(err, entra.ErrInvalidConfig) {
		t.Errorf("New(managed identity with an authority) = %v, want ErrInvalidConfig", err)
	}
	s := mustNew(t, entra.Config{Kind: entra.ManagedIdentity, Resource: entra.GraphResource}, entra.WithHTTPClient(client))
	_, _ = s.Token()
	if len(got) != 1 || got[0] != entra.DefaultManagedIdentityURL {
		t.Errorf("managed identity requests went to %v, want only %s", got, entra.DefaultManagedIdentityURL)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestWorkloadIdentitySendsTheFederatedToken(t *testing.T) {
	ent := entratest.New(t)
	ent.AddFederatedApp(tenant, clientID, sa)
	tokenFile := filepath.Join(t.TempDir(), "azure-identity-token")
	writeFile(t, tokenFile, ent.FederatedToken(sa, time.Now().Add(time.Hour))+"\n")
	s := mustNew(t, entra.Config{Kind: entra.WorkloadIdentity, Authority: ent.URL, TenantID: tenant, ClientID: clientID,
		FederatedToken: outbound.MustParseSecretRef("file:" + tokenFile), Resource: entra.DatabricksResource})
	if tok := token(t, s); !ent.ValidToken(tok) {
		t.Errorf("token %q wasn't issued by the fake", tok)
	}
	reqs := ent.Requests()
	if len(reqs) != 1 || reqs[0].GrantType != "client_credentials" || !reqs[0].Assertion || reqs[0].Scope != entra.DatabricksResource+"/.default" {
		t.Errorf("requests = %+v; want one client-credentials request with a client assertion", reqs)
	}
}

func TestWorkloadIdentityReadsTheRotatedFile(t *testing.T) {
	ent := entratest.New(t)
	ent.AddFederatedApp(tenant, clientID, sa)
	tokenFile := filepath.Join(t.TempDir(), "azure-identity-token")
	writeFile(t, tokenFile, ent.FederatedToken(sa, time.Now().Add(-time.Minute)))
	s := mustNew(t, entra.Config{Kind: entra.WorkloadIdentity, Authority: ent.URL, TenantID: tenant, ClientID: clientID,
		FederatedToken: outbound.MustParseSecretRef("file:" + tokenFile), Resource: entra.GraphResource})
	if _, err := s.Token(); err == nil || !strings.Contains(err.Error(), "AADSTS70021") {
		t.Errorf("token from an expired federated token: %v; want Entra's AADSTS70021 refusal", err)
	}
	// The cluster rotates the file. The same source reads the new token.
	writeFile(t, tokenFile, ent.FederatedToken(sa, time.Now().Add(time.Hour)))
	if tok := token(t, s); !ent.ValidToken(tok) {
		t.Errorf("token after the file rotated = %q; want one from the fake", tok)
	}
	// A token for another service account doesn't match the federated credential.
	writeFile(t, tokenFile, ent.FederatedToken("system:serviceaccount:app:other", time.Now().Add(time.Hour)))
	s.Invalidate()
	if _, err := s.Token(); err == nil || !strings.Contains(err.Error(), "AADSTS70021") {
		t.Errorf("token for another service account: %v; want Entra's AADSTS70021 refusal", err)
	}
}

// The fake issues hour-long tokens. A token is reused until DefaultRefreshBefore ahead of its
// expiry, and fetched again after.
func TestRefreshesBeforeExpiry(t *testing.T) {
	ent := entratest.New(t)
	ent.AddSecretApp(tenant, clientID, "s3cret")
	now := time.Now()
	s := mustNew(t, entra.Config{Kind: entra.ClientSecret, Authority: ent.URL, TenantID: tenant, ClientID: clientID,
		ClientSecret: "s3cret", Resource: entra.GraphResource}, entra.WithNow(func() time.Time { return now }))
	first := token(t, s)
	now = now.Add(time.Hour - entra.DefaultRefreshBefore - time.Second)
	if tok := token(t, s); tok != first {
		t.Errorf("token changed %v before the refresh window", entra.DefaultRefreshBefore+time.Second)
	}
	now = now.Add(2 * time.Second)
	if tok := token(t, s); tok == first || !ent.ValidToken(tok) {
		t.Errorf("token inside the refresh window = %q; want a new one from the fake", tok)
	}
	if n := len(ent.Requests()); n != 2 {
		t.Errorf("%d token requests, want 2", n)
	}
}

func TestConcurrentCallersShareOneFetch(t *testing.T) {
	ent := entratest.New(t)
	ent.AddSecretApp(tenant, clientID, "s3cret")
	s := mustNew(t, entra.Config{Kind: entra.ClientSecret, Authority: ent.URL, TenantID: tenant, ClientID: clientID,
		ClientSecret: "s3cret", Resource: entra.GraphResource})
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := s.Token(); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if n := len(ent.Requests()); n != 1 {
		t.Errorf("%d token requests from 20 concurrent callers, want 1", n)
	}
}

// One workload identity reads a Blob container as well as a SharePoint drive. Each resource gets
// its own token and cache, and the original source is unchanged.
func TestForResourceSignsForAnotherResource(t *testing.T) {
	const storage = "https://storage.azure.com"
	ent := entratest.New(t)
	ent.AddFederatedApp(tenant, clientID, sa)
	ent.AddManagedIdentity("user-assigned-id")
	tokenFile := filepath.Join(t.TempDir(), "azure-identity-token")
	writeFile(t, tokenFile, ent.FederatedToken(sa, time.Now().Add(time.Hour)))
	wi := mustNew(t, entra.Config{Kind: entra.WorkloadIdentity, Authority: ent.URL, TenantID: tenant, ClientID: clientID,
		FederatedToken: outbound.MustParseSecretRef("file:" + tokenFile), Resource: entra.GraphResource})
	mi := mustNew(t, entra.Config{Kind: entra.ManagedIdentity, ClientID: "user-assigned-id", Resource: entra.GraphResource},
		entra.WithManagedIdentityURL(ent.ManagedIdentityURL()))

	for _, tc := range []struct {
		name string
		src  *entra.Source
		want string
	}{{"workload identity", wi, storage + "/.default"}, {"managed identity", mi, storage}} {
		before := len(ent.Requests())
		st := tc.src.ForResource(storage)
		for range 2 {
			if tok := token(t, st); !ent.ValidToken(tok) {
				t.Fatalf("%s: the storage token %q wasn't issued by the fake", tc.name, tok)
			}
		}
		reqs := ent.Requests()[before:]
		if len(reqs) != 1 || reqs[0].Scope != tc.want {
			t.Errorf("%s: two storage tokens made requests %+v; want one, for %q", tc.name, reqs, tc.want)
		}
		token(t, tc.src)
		if last := ent.Requests()[len(ent.Requests())-1]; last.Scope == tc.want {
			t.Errorf("%s: the Graph source asked for the storage resource", tc.name)
		}
	}
}

// An Entra refusal names the error code and keeps the trace lines and the secret out of the
// error.
func TestRefusalNamesTheCodeOnly(t *testing.T) {
	ent := entratest.New(t)
	ent.AddSecretApp(tenant, clientID, "s3cret")
	s := mustNew(t, entra.Config{Kind: entra.ClientSecret, Authority: ent.URL, TenantID: tenant, ClientID: clientID,
		ClientSecret: "wrong-secret", Resource: entra.GraphResource})
	_, err := s.Token()
	if err == nil || !strings.Contains(err.Error(), "AADSTS7000215") {
		t.Fatalf("Token with a wrong secret = %v, want Entra's AADSTS7000215", err)
	}
	if strings.Contains(err.Error(), "wrong-secret") || strings.Contains(err.Error(), "Trace ID") {
		t.Errorf("error %q holds the secret or Entra's trace lines", err)
	}
}

func TestNewChecksTheConfig(t *testing.T) {
	base := entra.Config{Kind: entra.ClientSecret, TenantID: tenant, ClientID: clientID, ClientSecret: "s", Resource: entra.GraphResource}
	if _, err := entra.New(base); err != nil {
		t.Fatalf("New(secret) = %v", err)
	}
	for name, mod := range map[string]func(*entra.Config){
		"no kind":            func(c *entra.Config) { c.Kind = "" },
		"no resource":        func(c *entra.Config) { c.Resource = "" },
		"no tenant":          func(c *entra.Config) { c.TenantID = "" },
		"no client":          func(c *entra.Config) { c.ClientID = "" },
		"no secret":          func(c *entra.Config) { c.ClientSecret = "" },
		"plain http":         func(c *entra.Config) { c.Authority = "http://login.example.com" },
		"not a url":          func(c *entra.Config) { c.Authority = "login.example.com" },
		"cert without pem":   func(c *entra.Config) { c.Kind = entra.Certificate },
		"mi with a tenant":   func(c *entra.Config) { c.Kind, c.ClientSecret = entra.ManagedIdentity, "" },
		"mi with a secret":   func(c *entra.Config) { c.Kind, c.TenantID = entra.ManagedIdentity, "" },
		"wi without a token": func(c *entra.Config) { c.Kind = entra.WorkloadIdentity },
		"wi with an env ref": func(c *entra.Config) {
			c.Kind, c.FederatedToken = entra.WorkloadIdentity, outbound.MustParseSecretRef("env:AZURE_FEDERATED_TOKEN")
		},
	} {
		c := base
		mod(&c)
		if _, err := entra.New(c); !errors.Is(err, entra.ErrInvalidConfig) {
			t.Errorf("%s: New = %v, want ErrInvalidConfig", name, err)
		}
	}
	for name, c := range map[string]entra.Config{
		"system-assigned managed identity": {Kind: entra.ManagedIdentity, Resource: entra.GraphResource},
		"workload identity": {Kind: entra.WorkloadIdentity, TenantID: tenant, ClientID: clientID, Resource: entra.GraphResource,
			FederatedToken: outbound.MustParseSecretRef("file:/var/run/secrets/azure/tokens/azure-identity-token")},
		"loopback authority": {Kind: entra.ClientSecret, Authority: "http://127.0.0.1:8080", TenantID: tenant, ClientID: clientID,
			ClientSecret: "s", Resource: entra.GraphResource},
	} {
		if _, err := entra.New(c); err != nil {
			t.Errorf("New(%s) = %v", name, err)
		}
	}
}

func TestTokenContextHonorsCancel(t *testing.T) {
	ent := entratest.New(t)
	ent.AddSecretApp(tenant, clientID, "s3cret")
	s := mustNew(t, entra.Config{Kind: entra.ClientSecret, Authority: ent.URL, TenantID: tenant, ClientID: clientID,
		ClientSecret: "s3cret", Resource: entra.GraphResource})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.TokenContext(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("TokenContext with a cancelled context = %v, want context.Canceled", err)
	}
}
