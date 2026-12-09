// Package appstoretest provides a shared contract test suite for all
// AppRegistrationStore implementations. Each backend (inmem, fs, gorm)
// calls these tests with its own factory function. Mirrors keystoretest.
package appstoretest

import (
	"context"
	"sort"
	"testing"
	"time"

	"github.com/panyam/oneauth/core"
)

// Factory creates a fresh AppRegistrationStore for each test.
type Factory func(t *testing.T) core.AppRegistrationStore

// RunAll runs the complete AppRegistrationStore test suite against the provided factory.
func RunAll(t *testing.T, factory Factory) {
	t.Run("SaveAndGet", func(t *testing.T) { TestSaveAndGet(t, factory) })
	t.Run("NotFound", func(t *testing.T) { TestNotFound(t, factory) })
	t.Run("DeleteApp", func(t *testing.T) { TestDeleteApp(t, factory) })
	t.Run("DeleteNonexistent", func(t *testing.T) { TestDeleteNonexistent(t, factory) })
	t.Run("OverwriteApp", func(t *testing.T) { TestOverwriteApp(t, factory) })
	t.Run("ListApps", func(t *testing.T) { TestListApps(t, factory) })
	t.Run("ListAppsEmpty", func(t *testing.T) { TestListAppsEmpty(t, factory) })
	t.Run("Persistence", func(t *testing.T) { TestPersistence(t, factory) })
	t.Run("AllFieldsRoundTrip", func(t *testing.T) { TestAllFieldsRoundTrip(t, factory) })
}

func saveApp(t *testing.T, s core.AppRegistrationStore, app *core.AppRegistration) {
	t.Helper()
	if _, err := s.SaveApp(context.Background(), &core.SaveAppRequest{App: app}); err != nil {
		t.Fatalf("SaveApp failed: %v", err)
	}
}

func getApp(t *testing.T, s core.AppRegistrationStore, clientID string) (*core.AppRegistration, error) {
	t.Helper()
	resp, err := s.GetApp(context.Background(), &core.GetAppRequest{ClientID: clientID})
	if err != nil {
		return nil, err
	}
	return resp.App, nil
}

// TestSaveAndGet verifies that SaveApp followed by GetApp returns the saved registration.
func TestSaveAndGet(t *testing.T, factory Factory) {
	s := factory(t)

	app := &core.AppRegistration{
		ClientID:     "app_abc",
		ClientDomain: "example.com",
		SigningAlg:   "HS256",
		CreatedAt:    time.Now().UTC().Truncate(time.Second),
	}

	saveApp(t, s, app)

	got, err := getApp(t, s, "app_abc")
	if err != nil {
		t.Fatalf("GetApp failed: %v", err)
	}
	if got.ClientID != "app_abc" {
		t.Errorf("ClientID=%q, want app_abc", got.ClientID)
	}
	if got.ClientDomain != "example.com" {
		t.Errorf("ClientDomain=%q, want example.com", got.ClientDomain)
	}
	if got.SigningAlg != "HS256" {
		t.Errorf("SigningAlg=%q, want HS256", got.SigningAlg)
	}
}

// TestNotFound verifies that GetApp on a missing client_id returns ErrAppNotFound.
func TestNotFound(t *testing.T, factory Factory) {
	s := factory(t)

	_, err := s.GetApp(context.Background(), &core.GetAppRequest{ClientID: "does-not-exist"})
	if err != core.ErrAppNotFound {
		t.Errorf("expected ErrAppNotFound, got %v", err)
	}
}

// TestDeleteApp verifies that DeleteApp removes the registration and subsequent
// GetApp returns ErrAppNotFound.
func TestDeleteApp(t *testing.T, factory Factory) {
	s := factory(t)

	app := &core.AppRegistration{ClientID: "app_del", SigningAlg: "HS256", CreatedAt: time.Now()}
	saveApp(t, s, app)

	if _, err := s.DeleteApp(context.Background(), &core.DeleteAppRequest{ClientID: "app_del"}); err != nil {
		t.Fatalf("DeleteApp failed: %v", err)
	}

	if _, err := s.GetApp(context.Background(), &core.GetAppRequest{ClientID: "app_del"}); err != core.ErrAppNotFound {
		t.Errorf("expected ErrAppNotFound after delete, got %v", err)
	}
}

// TestDeleteNonexistent verifies that deleting a missing client_id returns ErrAppNotFound,
// matching KeyStorage.DeleteKey semantics.
func TestDeleteNonexistent(t *testing.T, factory Factory) {
	s := factory(t)

	_, err := s.DeleteApp(context.Background(), &core.DeleteAppRequest{ClientID: "never-existed"})
	if err != core.ErrAppNotFound {
		t.Errorf("expected ErrAppNotFound, got %v", err)
	}
}

// TestOverwriteApp verifies that SaveApp on an existing client_id replaces the
// stored registration with the new metadata.
func TestOverwriteApp(t *testing.T, factory Factory) {
	s := factory(t)

	original := &core.AppRegistration{ClientID: "app_ow", ClientDomain: "old.example", SigningAlg: "HS256", CreatedAt: time.Now()}
	updated := &core.AppRegistration{ClientID: "app_ow", ClientDomain: "new.example", SigningAlg: "RS256", CreatedAt: time.Now()}

	saveApp(t, s, original)
	saveApp(t, s, updated)

	got, err := getApp(t, s, "app_ow")
	if err != nil {
		t.Fatalf("GetApp failed: %v", err)
	}
	if got.ClientDomain != "new.example" {
		t.Errorf("ClientDomain=%q, want new.example (overwrite)", got.ClientDomain)
	}
	if got.SigningAlg != "RS256" {
		t.Errorf("SigningAlg=%q, want RS256 (overwrite)", got.SigningAlg)
	}
}

// TestListApps verifies that ListApps returns every saved registration.
func TestListApps(t *testing.T, factory Factory) {
	s := factory(t)

	for _, id := range []string{"app_alpha", "app_beta", "app_gamma"} {
		saveApp(t, s, &core.AppRegistration{ClientID: id, SigningAlg: "HS256", CreatedAt: time.Now()})
	}

	listResp, err := s.ListApps(context.Background(), &core.ListAppsRequest{})
	if err != nil {
		t.Fatalf("ListApps failed: %v", err)
	}
	apps := listResp.Apps
	if len(apps) != 3 {
		t.Fatalf("expected 3 apps, got %d", len(apps))
	}

	gotIDs := make([]string, 0, len(apps))
	for _, a := range apps {
		gotIDs = append(gotIDs, a.ClientID)
	}
	sort.Strings(gotIDs)
	want := []string{"app_alpha", "app_beta", "app_gamma"}
	for i, id := range want {
		if gotIDs[i] != id {
			t.Errorf("apps[%d]=%s, want %s", i, gotIDs[i], id)
		}
	}
}

// TestListAppsEmpty verifies that ListApps on a fresh store returns an empty slice
// (not an error).
func TestListAppsEmpty(t *testing.T, factory Factory) {
	s := factory(t)

	listResp, err := s.ListApps(context.Background(), &core.ListAppsRequest{})
	if err != nil {
		t.Fatalf("ListApps failed: %v", err)
	}
	if len(listResp.Apps) != 0 {
		t.Errorf("expected 0 apps, got %d", len(listResp.Apps))
	}
}

// TestPersistence verifies that a saved registration is visible to subsequent reads
// from the same store handle. For persistent backends (FS, GORM) this catches
// write-buffering bugs; for InMem it is trivially true.
func TestPersistence(t *testing.T, factory Factory) {
	s := factory(t)

	app := &core.AppRegistration{ClientID: "app_persist", ClientDomain: "p.example", SigningAlg: "HS256", CreatedAt: time.Now()}
	saveApp(t, s, app)

	got, err := getApp(t, s, "app_persist")
	if err != nil {
		t.Fatalf("GetApp after save failed: %v", err)
	}
	if got.ClientDomain != "p.example" {
		t.Errorf("ClientDomain=%q, want p.example", got.ClientDomain)
	}
}

// TestAllFieldsRoundTrip verifies that every field on AppRegistration survives a
// SaveApp/GetApp round-trip. Catches backend serialization bugs (e.g., GORM
// forgetting to JSON-encode slice fields).
func TestAllFieldsRoundTrip(t *testing.T, factory Factory) {
	s := factory(t)

	created := time.Now().UTC().Truncate(time.Second)
	app := &core.AppRegistration{
		ClientID:                  "app_full",
		ClientDomain:              "full.example",
		SigningAlg:                "RS256",
		AuthorizationDetailsTypes: []string{"payment_initiation", "account_information"},
		CreatedAt:                 created,
		Revoked:                   false,
		ClientName:                "Full App",
		ClientURI:                 "https://full.example",
		RedirectURIs:              []string{"https://full.example/cb", "http://localhost/cb"},
		GrantTypes:                []string{"authorization_code", "refresh_token"},
		Scope:                     "read write",
		TokenEndpointAuthMethod:   "private_key_jwt",
		RegistrationAccessToken:   "reg-tok-abc",
		RegistrationClientURI:     "https://issuer.example/apps/dcr/app_full",

		BackchannelLogoutURI:               "https://full.example/bcl",
		BackchannelLogoutSessionRequired:   true,
		DPoPBoundAccessTokens:              true,
		RequirePushedAuthorizationRequests: true,
		RequireSignedRequestObject:         true,
		RequestObjectSigningAlg:            "ES256",

		JWKSURI:                        "https://full.example/jwks.json",
		TokenEndpointAuthSigningAlg:    "PS256",
		LogoURI:                        "https://full.example/logo.png",
		PolicyURI:                      "https://full.example/privacy",
		TOSURI:                         "https://full.example/terms",
		SubjectType:                    "pairwise",
		SectorIdentifierURI:            "https://full.example/sector.json",
		SectorIdentifier:               "full.example",
		UserinfoSignedResponseAlg:      "RS256",
		AuthorizationSignedResponseAlg: "PS256",
		ResponseTypes:                  []string{"code", "id_token token"},
	}

	saveApp(t, s, app)

	got, err := getApp(t, s, "app_full")
	if err != nil {
		t.Fatalf("GetApp failed: %v", err)
	}

	if got.ClientName != "Full App" {
		t.Errorf("ClientName=%q, want %q", got.ClientName, "Full App")
	}
	if got.ClientURI != "https://full.example" {
		t.Errorf("ClientURI=%q", got.ClientURI)
	}
	if len(got.RedirectURIs) != 2 || got.RedirectURIs[0] != "https://full.example/cb" {
		t.Errorf("RedirectURIs=%v", got.RedirectURIs)
	}
	if len(got.GrantTypes) != 2 || got.GrantTypes[0] != "authorization_code" {
		t.Errorf("GrantTypes=%v", got.GrantTypes)
	}
	if got.Scope != "read write" {
		t.Errorf("Scope=%q", got.Scope)
	}
	if got.TokenEndpointAuthMethod != "private_key_jwt" {
		t.Errorf("TokenEndpointAuthMethod=%q", got.TokenEndpointAuthMethod)
	}
	if got.RegistrationAccessToken != "reg-tok-abc" {
		t.Errorf("RegistrationAccessToken=%q", got.RegistrationAccessToken)
	}
	if got.RegistrationClientURI != "https://issuer.example/apps/dcr/app_full" {
		t.Errorf("RegistrationClientURI=%q", got.RegistrationClientURI)
	}
	if len(got.AuthorizationDetailsTypes) != 2 || got.AuthorizationDetailsTypes[0] != "payment_initiation" {
		t.Errorf("AuthorizationDetailsTypes=%v", got.AuthorizationDetailsTypes)
	}
	// Losing these turns features off silently after a restart: no
	// back-channel logout, and bearer tokens for a client registered as
	// DPoP-only (RFC 9449 §5.2).
	if got.BackchannelLogoutURI != "https://full.example/bcl" {
		t.Errorf("BackchannelLogoutURI=%q", got.BackchannelLogoutURI)
	}
	if !got.BackchannelLogoutSessionRequired {
		t.Errorf("BackchannelLogoutSessionRequired=false, want true")
	}
	if !got.DPoPBoundAccessTokens {
		t.Errorf("DPoPBoundAccessTokens=false, want true")
	}
	if !got.RequirePushedAuthorizationRequests {
		t.Errorf("RequirePushedAuthorizationRequests=false, want true")
	}
	// Losing jwks_uri locks a private_key_jwt client out after a restart,
	// since it has no stored key (issue 507).
	if got.JWKSURI != "https://full.example/jwks.json" {
		t.Errorf("JWKSURI=%q", got.JWKSURI)
	}
	if !got.RequireSignedRequestObject {
		t.Errorf("RequireSignedRequestObject=false, want true")
	}
	if got.RequestObjectSigningAlg != "ES256" {
		t.Errorf("RequestObjectSigningAlg=%q, want ES256", got.RequestObjectSigningAlg)
	}
	if got.TokenEndpointAuthSigningAlg != "PS256" {
		t.Errorf("TokenEndpointAuthSigningAlg=%q", got.TokenEndpointAuthSigningAlg)
	}
	if got.LogoURI != "https://full.example/logo.png" || got.PolicyURI != "https://full.example/privacy" || got.TOSURI != "https://full.example/terms" {
		t.Errorf("logo/policy/tos = %q %q %q", got.LogoURI, got.PolicyURI, got.TOSURI)
	}
	// Losing the sector after a restart would give every user of a
	// pairwise client a new sub (issue 507).
	if got.SubjectType != "pairwise" || got.SectorIdentifierURI != "https://full.example/sector.json" || got.SectorIdentifier != "full.example" {
		t.Errorf("subject_type/sector = %q %q %q", got.SubjectType, got.SectorIdentifierURI, got.SectorIdentifier)
	}
	if got.UserinfoSignedResponseAlg != "RS256" {
		t.Errorf("userinfo_signed_response_alg = %q, want RS256", got.UserinfoSignedResponseAlg)
	}
	if got.AuthorizationSignedResponseAlg != "PS256" {
		t.Errorf("authorization_signed_response_alg = %q, want PS256", got.AuthorizationSignedResponseAlg)
	}
	// Losing response_types would drop an implicit client back to code
	// only after a restart (issue 507).
	if len(got.ResponseTypes) != 2 || got.ResponseTypes[1] != "id_token token" {
		t.Errorf("ResponseTypes=%v", got.ResponseTypes)
	}
}
