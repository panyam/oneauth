package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// certFor writes a self-signed certificate for 127.0.0.1 and localhost and its key to
// dir, and returns their paths and a pool that trusts the certificate.
func certFor(t *testing.T, dir string) (string, string, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "127.0.0.1"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, DNSNames: []string{"localhost"}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IsCA: true, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPath, keyPath := filepath.Join(dir, "fake.pem"), filepath.Join(dir, "fake.key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return certPath, keyPath, pool
}

// The command serves the issuer over HTTPS at its --base-url, a name for
// its listen address, names that
// URL on its control address, and signs in the person /signin-as picks
// through the authorization code flow. An unknown person is 404.
func TestFakeOIDCServesAnIssuerOverTLSAndSignsInWhomTheControlPicks(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath, pool := certFor(t, dir)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listen := ln.Addr().String()
	ln.Close()
	_, port, _ := net.SplitHostPort(listen)
	base := "https://localhost:" + port
	const redirect = "https://app.test/signin/oidc/callback/"
	seedPath := filepath.Join(dir, "seed.json")
	if err := os.WriteFile(seedPath, []byte(`{"clients": [{"id": "app", "secret": "s", "redirect_uris": ["`+redirect+`"]}],
		"users": [{"sub": "u-in", "claims": {"email": "in@example.com", "email_verified": true, "groups": ["g-allowed"]}}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan string, 1)
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, []string{"--seed", seedPath, "--listen", listen, "--base-url", base, "--tls-cert", certPath, "--tls-key", keyPath},
			io.Discard, func(c string) { ready <- c })
	}()
	t.Cleanup(func() { cancel(); <-done })
	var ctl string
	select {
	case ctl = <-ready:
	case err := <-done:
		t.Fatalf("fakeoidc stopped before it was ready: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("fakeoidc was not ready within 10s")
	}

	var answer map[string]string
	getJSON(t, http.DefaultClient, ctl+"/", &answer)
	if answer["issuer"] != base {
		t.Fatalf("the control address names issuer %q, want %q", answer["issuer"], base)
	}
	browser := &http.Client{
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	var doc map[string]any
	getJSON(t, browser, base+"/.well-known/openid-configuration", &doc)
	if doc["issuer"] != base || doc["token_endpoint"] != base+"/token" {
		t.Fatalf("discovery over HTTPS names issuer %v and token endpoint %v, want %s and %s/token", doc["issuer"], doc["token_endpoint"], base, base)
	}

	if resp, err := http.PostForm(ctl+"/signin-as", url.Values{"sub": {"u-nobody"}}); err != nil || resp.StatusCode != http.StatusNotFound {
		t.Fatalf("signing in someone the seed lacks answered %v, %v; want 404", resp, err)
	}
	if resp, err := http.PostForm(ctl+"/signin-as", url.Values{"sub": {"u-in"}}); err != nil || resp.StatusCode != http.StatusNoContent {
		t.Fatalf("POST /signin-as u-in answered %v, %v; want 204", resp, err)
	}
	const verifier = "a-verifier-long-enough-to-satisfy-rfc-7636-forty-three-chars"
	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{"client_id": {"app"}, "redirect_uri": {redirect}, "response_type": {"code"}, "scope": {"openid"},
		"state": {"st"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"}}
	resp, err := browser.Get(base + "/authorize?" + q.Encode())
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	loc, _ := url.Parse(resp.Header.Get("Location"))
	code := loc.Query().Get("code")
	if resp.StatusCode != http.StatusFound || code == "" {
		t.Fatalf("/authorize answered %d to %s, want a redirect with a code", resp.StatusCode, loc)
	}
	resp, err = browser.PostForm(base+"/token", url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirect},
		"code_verifier": {verifier}, "client_id": {"app"}, "client_secret": {"s"}})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var tok map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&tok); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("/token answered %d, %v: %v", resp.StatusCode, err, tok)
	}
	parts := strings.Split(tok["id_token"].(string), ".")
	payload, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var claims map[string]any
	_ = json.Unmarshal(payload, &claims)
	if claims["iss"] != base || claims["sub"] != "u-in" || claims["email"] != "in@example.com" {
		t.Errorf("the ID token says iss %v, sub %v, email %v; want %s, u-in, in@example.com", claims["iss"], claims["sub"], claims["email"], base)
	}
}

func getJSON(t *testing.T, c *http.Client, u string, v any) {
	t.Helper()
	resp, err := c.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if err := json.NewDecoder(resp.Body).Decode(v); err != nil {
		t.Fatalf("GET %s: %v", u, err)
	}
}
