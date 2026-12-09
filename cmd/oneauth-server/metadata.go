package main

import (
	"fmt"
	"github.com/panyam/oneauth/localauth"
	"slices"

	"github.com/panyam/oneauth/apiauth"
	"github.com/panyam/oneauth/utils"
)

// serverASMetadata is the RFC 8414 document for this server, before the
// device flow and DPoP add their parts. It advertises only what the server
// mounts: the code response type, RFC 9207 iss and the "none" auth method
// (public clients redeeming codes) only when /authorize is on, PAR when
// it's enabled, and under fapi2 only what FAPI 2.0 allows.
func serverASMetadata(cfg *Config, baseURL string, codeFlow bool) *apiauth.ASServerMetadata {
	meta := &apiauth.ASServerMetadata{
		Issuer:                   baseURL,
		TokenEndpoint:            baseURL + "/api/token",
		JWKSURI:                  baseURL + "/.well-known/jwks.json",
		IntrospectionEndpoint:    baseURL + "/oauth/introspect",
		RevocationEndpoint:       baseURL + "/oauth/revoke",
		RegistrationEndpoint:     baseURL + "/apps/dcr",
		TokenEndpointAuthMethods: []string{"client_secret_basic", "client_secret_post", "private_key_jwt", "client_secret_jwt"},
		TokenEndpointAuthSigningAlgValuesSupported: []string{"RS256", "PS256", "ES256", "HS256", "HS384", "HS512"},
		CodeChallengeMethodsSupported:              []string{"S256"},
		SubjectTypesSupported:                      subjectTypes(cfg),
		ScopesSupported:                            cfg.JWT.ScopesSupported,
		ClaimsSupported:                            cfg.JWT.ClaimsSupported,
		AuthorizationDetailsTypesSupported:         cfg.JWT.AuthorizationDetailsTypes,
	}
	if codeFlow {
		meta.AuthorizationEndpoint = baseURL + "/authorize"
		meta.ResponseTypesSupported = []string{"code"}
		if cfg.CodeFlow.Implicit {
			meta.ResponseTypesSupported = append(meta.ResponseTypesSupported, "id_token", "id_token token")
		}
		meta.ResponseModesSupported = responseModes(cfg)
		iss := true
		meta.AuthorizationResponseIssParameterSupported = &iss
		meta.TokenEndpointAuthMethods = append(meta.TokenEndpointAuthMethods, "none")
		meta.ClientIDMetadataDocumentSupported = cfg.CodeFlow.ClientIDMetadataDocuments
		if cfg.CodeFlow.OIDC {
			// OIDC Discovery §3: userinfo_endpoint is RECOMMENDED and
			// id_token_signing_alg_values_supported REQUIRED.
			meta.UserinfoEndpoint = baseURL + "/userinfo"
			meta.IDTokenSigningAlgValuesSupported = []string{cfg.JWT.SigningAlg}
			// OIDC Core §5.3.2: a client may register for signed
			// userinfo, which the ID-token key signs.
			meta.UserinfoSigningAlgValuesSupported = userinfoSigningAlgs(cfg)
			meta.ACRValuesSupported = cfg.CodeFlow.ACRValues
			// OIDC Core §5.5: authorize and the tokens honour `claims`.
			meta.ClaimsParameterSupported = true
		}
		if cfg.CodeFlow.JARM.Enabled {
			// JARM §4: the algorithms signed responses use, the AS key's.
			meta.AuthorizationSigningAlgValuesSupported = jarmSigningAlgs(cfg)
		}
		if jar := jarConfig(cfg); jar != nil {
			// RFC 9101 §10.5 and OIDC Discovery §3.
			supported := true
			meta.RequestParameterSupported = &supported
			meta.RequestObjectSigningAlgValuesSupported = apiauth.RequestObjectSigningAlgsFor(jar, cfg.FAPI2)
			if jar.RequireSignedRequestObject {
				meta.RequireSignedRequestObject = &supported
			}
		}
		if cfg.CodeFlow.PAR.Enabled {
			meta.PushedAuthorizationRequestEndpoint = baseURL + "/par"
			if cfg.CodeFlow.PAR.Required || cfg.FAPI2 {
				required := true
				meta.RequirePushedAuthorizationRequests = &required
			}
		}
	}
	if cfg.FAPI2 {
		// FAPI 2.0 §5.3.2.1 #6 and §5.4.1: private_key_jwt only, with an
		// algorithm the profile allows and oneauth verifies.
		meta.TokenEndpointAuthMethods = []string{"private_key_jwt"}
		meta.TokenEndpointAuthSigningAlgValuesSupported = []string{"PS256", "ES256"}
	}
	return meta
}

// baseGrantTypes is the grant_types_supported list before the device and
// code flows add theirs. FAPI 2.0 §5.3.2.1 #2 rules out the password
// grant.
func baseGrantTypes(cfg *Config) []string {
	if cfg.FAPI2 {
		return []string{"refresh_token", "client_credentials"}
	}
	return []string{"password", "refresh_token", "client_credentials"}
}

// checkOIDC refuses code_flow.oidc without an asymmetric signing key: a
// client verifies an ID token against the JWKS, which publishes no HMAC
// secret (OIDC Core §10.1 signs an HMAC ID token with the client's own
// secret instead).
func checkOIDC(cfg *Config) error {
	if !cfg.CodeFlow.OIDC {
		return nil
	}
	if !cfg.CodeFlow.Enabled {
		return fmt.Errorf("code_flow.oidc needs code_flow.enabled: ID tokens come from the authorization code grant")
	}
	if alg := cfg.JWT.SigningAlg; !utils.IsAsymmetricAlg(alg) {
		if alg == "" {
			alg = "HS256 (the default)"
		}
		return fmt.Errorf("code_flow.oidc needs jwt.signing_alg RS256, PS256 or ES256, got %s: clients verify ID tokens against the JWKS, which has no HMAC secret", alg)
	}
	return nil
}

// checkJARM refuses code_flow.jarm without the code flow or without an
// asymmetric signing key: a client verifies a signed response against the
// JWKS, which publishes no HMAC secret.
func checkJARM(cfg *Config) error {
	if !cfg.CodeFlow.JARM.Enabled {
		return nil
	}
	if !cfg.CodeFlow.Enabled {
		return fmt.Errorf("code_flow.jarm needs code_flow.enabled: JARM signs /authorize responses")
	}
	if alg := cfg.JWT.SigningAlg; !utils.IsAsymmetricAlg(alg) {
		if alg == "" {
			alg = "HS256 (the default)"
		}
		return fmt.Errorf("code_flow.jarm needs jwt.signing_alg RS256, PS256 or ES256, got %s: clients verify signed responses against the JWKS, which has no HMAC secret", alg)
	}
	return nil
}

// checkFAPI2 refuses a fapi2 config the server can't honor: FAPI 2.0
// needs sender-constrained tokens (dpop), an access-token signing algorithm
// it allows, and, when /authorize is served, PAR.
func checkFAPI2(cfg *Config) error {
	if !cfg.FAPI2 {
		return nil
	}
	if alg := cfg.JWT.SigningAlg; alg != "ES256" && alg != "PS256" {
		if alg == "" {
			alg = "HS256 (the default)"
		}
		return fmt.Errorf("fapi2 needs jwt.signing_alg: ES256 or PS256, got %s: FAPI 2.0 §5.4.1 allows PS256, ES256 and EdDSA, and oneauth signs with the first two", alg)
	}
	if !cfg.DPoP.Enabled {
		return fmt.Errorf("fapi2 needs dpop.enabled: FAPI 2.0 §5.3.2.1 allows sender-constrained access tokens only")
	}
	if cfg.CodeFlow.Enabled && !cfg.CodeFlow.PAR.Enabled {
		return fmt.Errorf("fapi2 with code_flow needs code_flow.par.enabled: FAPI 2.0 §5.3.2.2 accepts authorization requests only through PAR")
	}
	if pkcePolicy(cfg) != apiauth.PKCERequired {
		return fmt.Errorf("fapi2 needs code_flow.pkce: required: FAPI 2.0 §5.3.2.2 requires PKCE from every client")
	}
	return nil
}

// responseModes is response_modes_supported: the modes MountAuthorize
// accepts. Fragment is there only with code_flow.implicit, and the JARM
// modes only with code_flow.jarm, as AuthorizationHandler.ResponseModesSupported
// has them.
func responseModes(cfg *Config) []string {
	modes := []string{apiauth.ResponseModeQuery, apiauth.ResponseModeFormPost}
	if cfg.CodeFlow.Implicit {
		modes = []string{apiauth.ResponseModeQuery, apiauth.ResponseModeFragment, apiauth.ResponseModeFormPost}
	}
	if cfg.CodeFlow.JARM.Enabled {
		modes = append(modes, apiauth.ResponseModeJWT, apiauth.ResponseModeQueryJWT, apiauth.ResponseModeFragmentJWT, apiauth.ResponseModeFormPostJWT)
	}
	return modes
}

// checkImplicit refuses code_flow.implicit without OIDC, since the
// implicit flow returns an ID token, and under fapi2, which forbids it
// (FAPI 2.0 §5.3.2.2 allows response_type code only).
func checkImplicit(cfg *Config) error {
	if !cfg.CodeFlow.Implicit {
		return nil
	}
	if !cfg.CodeFlow.OIDC {
		return fmt.Errorf("code_flow.implicit needs code_flow.oidc: the implicit flow returns an ID token")
	}
	if cfg.FAPI2 {
		return fmt.Errorf("code_flow.implicit can't be used with fapi2: FAPI 2.0 §5.3.2.2 allows response_type code only")
	}
	return nil
}

// checkClientIDMetadataDocuments refuses code_flow.client_id_metadata_documents
// under fapi2, since FAPI 2.0 allows registered confidential clients only.
func checkClientIDMetadataDocuments(cfg *Config) error {
	if cfg.CodeFlow.ClientIDMetadataDocuments && cfg.FAPI2 {
		return fmt.Errorf("code_flow.client_id_metadata_documents can't be used with fapi2: FAPI 2.0 allows registered confidential clients only")
	}
	return nil
}

// implicitGrantTypes is the grant type code_flow.implicit adds to
// grant_types_supported: "implicit", or none when it's off.
func implicitGrantTypes(cfg *Config) []string {
	if cfg.CodeFlow.Enabled && cfg.CodeFlow.Implicit {
		return []string{"implicit"}
	}
	return nil
}

// checkSignup refuses a signup.profile_claims entry that isn't a standard
// OIDC profile claim, at startup rather than on every signup.
func checkSignup(cfg *Config) error {
	if _, err := localauth.ParseSignupProfile(nil, cfg.Signup.ProfileClaims); err != nil {
		return fmt.Errorf("signup.profile_claims: %w", err)
	}
	return nil
}

// checkPKCE refuses a code_flow.pkce value the server doesn't know.
func checkPKCE(cfg *Config) error {
	switch cfg.CodeFlow.PKCE {
	case "", "required", string(apiauth.PKCEOptionalForConfidential):
		return nil
	}
	return fmt.Errorf("code_flow.pkce must be required or optional_for_confidential, got %q", cfg.CodeFlow.PKCE)
}

// pkcePolicy maps code_flow.pkce to the apiauth policy; checkPKCE has
// already refused anything else.
func pkcePolicy(cfg *Config) apiauth.PKCEPolicy {
	if cfg.CodeFlow.PKCE == string(apiauth.PKCEOptionalForConfidential) {
		return apiauth.PKCEOptionalForConfidential
	}
	return apiauth.PKCERequired
}

// subjectTypes is subject_types_supported: public, plus pairwise when
// code_flow.pairwise_salt is set (issue 507).
func subjectTypes(cfg *Config) []string {
	if cfg.CodeFlow.OIDC && cfg.CodeFlow.PairwiseSalt != "" {
		return []string{"public", "pairwise"}
	}
	return []string{"public"}
}

// userinfoSigningAlgs is what the userinfo endpoint signs with: the ID
// token's algorithm, when OIDC is on.
func userinfoSigningAlgs(cfg *Config) []string {
	if !cfg.CodeFlow.OIDC {
		return nil
	}
	return []string{cfg.JWT.SigningAlg}
}

// jarConfig is the request-object setting code_flow.jar asks for, or nil
// when it is off or the code flow is.
func jarConfig(cfg *Config) *apiauth.JARConfig {
	if !cfg.CodeFlow.Enabled || !cfg.CodeFlow.JAR.Enabled {
		return nil
	}
	return &apiauth.JARConfig{RequireSignedRequestObject: cfg.CodeFlow.JAR.RequireSignedRequestObject}
}

// jarmSigningAlgs is what JARM authorization responses are signed with:
// the AS key's algorithm, when code_flow.jarm is on. DCR accepts only
// these for authorization_signed_response_alg.
func jarmSigningAlgs(cfg *Config) []string {
	if !cfg.CodeFlow.Enabled || !cfg.CodeFlow.JARM.Enabled {
		return nil
	}
	return []string{cfg.JWT.SigningAlg}
}

// authContext is the acr and amr of a password login at this server, for
// a client that asked for acrValues (OIDC Core §3.1.2.1): the first of
// them the server meets (code_flow.acr_values), or else its first class.
func authContext(cfg *Config, acrValues []string) apiauth.AuthContext {
	ac := apiauth.AuthContext{AMR: []string{"pwd"}}
	for _, v := range acrValues {
		if slices.Contains(cfg.CodeFlow.ACRValues, v) {
			ac.ACR = v
			return ac
		}
	}
	if len(cfg.CodeFlow.ACRValues) > 0 {
		ac.ACR = cfg.CodeFlow.ACRValues[0]
	}
	return ac
}
