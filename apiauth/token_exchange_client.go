package apiauth

import (
	"context"
	"fmt"
	"slices"

	"github.com/panyam/oneauth/core"
)

// authenticateExchangeClient authenticates the client asking for an exchange
// and returns its client_id and registration. The registration is nil for a
// client known only to the KeyStore.
//
// RFC 8693 §2.1 leaves client authentication to the AS. This AS always wants
// it, because whoever holds a subject token could otherwise trade it for
// another one: a help desk that receives Maya's token could turn it into a
// payroll token. A public client has nothing to prove itself with, so it can't
// exchange.
func (x *tokenExchanger) authenticateExchangeClient(ctx context.Context, req *TokenExchangeRequest) (string, *core.AppRegistration, error) {
	if x.authenticator == nil {
		return "", nil, invalidClient("no client authenticator configured")
	}
	if req.ClientSecret == "" && req.ClientAssertion == "" {
		return "", nil, invalidClient("token exchange requires client authentication")
	}
	resp, err := x.authenticator.AuthenticateClient(ctx, &AuthenticateClientRequest{
		ClientID:            req.ClientID,
		ClientSecret:        req.ClientSecret,
		ClientAssertionType: req.ClientAssertionType,
		ClientAssertion:     req.ClientAssertion,
		Audiences:           req.AcceptedAudiences,
	})
	if ge := clientMetadataGrantError(err); ge != nil {
		return "", nil, ge
	}
	if err != nil || resp == nil || resp.ClientID == "" {
		return "", nil, invalidClient("invalid client credentials")
	}
	if req.ClientID != "" && req.ClientID != resp.ClientID {
		return "", nil, invalidClient("authenticated client does not match client_id")
	}
	reg, gErr := clientRegistration(ctx, x.appStore, resp.ClientID)
	if gErr != nil {
		return "", nil, gErr
	}
	if reg == nil && x.appStore != nil && isFAPI(x.authenticator) {
		return "", nil, invalidClient("FAPI 2.0 requires a registered confidential client")
	}
	if reg != nil && !isConfidentialAuthMethod(reg.TokenEndpointAuthMethod) {
		return "", nil, invalidClient("a public client can't exchange tokens")
	}
	return resp.ClientID, reg, nil
}

// exchangeScopes returns the scopes an exchanged token gets. granted is what
// the subject token lists, and hasGranted says whether it lists scopes at all.
//
//   - The subject token lists scopes: the new token has at most those, and at
//     most the ones the client is registered for if it registered any.
//   - It lists none, as an OIDC ID token doesn't: the client's registered
//     scopes are the limit.
//   - Neither lists any: nobody granted a scope, so there is none to give.
//
// Asking for nothing gets everything within the limit. Asking for more is
// invalid_scope, so the client finds out.
func exchangeScopes(reg *core.AppRegistration, granted []string, hasGranted bool, requested []string) ([]string, *GrantError) {
	var registered []string
	if reg != nil {
		registered = core.ParseScopes(reg.Scope)
	}
	limit := registered
	if hasGranted {
		limit = nil
		for _, s := range granted {
			if len(registered) == 0 || slices.Contains(registered, s) {
				limit = append(limit, s)
			}
		}
	}
	if len(requested) == 0 {
		return limit, nil
	}
	for _, s := range requested {
		if slices.Contains(limit, s) {
			continue
		}
		switch {
		case hasGranted && !slices.Contains(granted, s):
			return nil, invalidScope(fmt.Sprintf("the subject token does not have scope %q", s))
		case len(registered) == 0:
			return nil, invalidScope(fmt.Sprintf("neither the subject token nor the client's registration grants scope %q", s))
		default:
			return nil, invalidScope(fmt.Sprintf("scope %q is not registered for this client", s))
		}
	}
	return requested, nil
}

// exchangeDetails checks requested authorization_details (RFC 9396) as
// exchangeScopes does scopes. Each must equal one the subject token has. A
// subject token with none at all leaves it to the types the client registered,
// and a client that registered no types gets none. Asking for nothing gets
// nothing, since leaving a detail out only narrows the token.
func exchangeDetails(reg *core.AppRegistration, granted []core.AuthorizationDetail, hasGranted bool, requested []core.AuthorizationDetail) *GrantError {
	if len(requested) == 0 {
		return nil
	}
	refuse := func(d core.AuthorizationDetail, why string) *GrantError {
		return &GrantError{Code: "invalid_authorization_details", Description: fmt.Sprintf("authorization_details type %q %s", d.Type, why), Status: 400}
	}
	for _, d := range requested {
		switch {
		case hasGranted && !slices.ContainsFunc(granted, func(g core.AuthorizationDetail) bool { return sameDetail(g, d) }):
			return refuse(d, "does not match one in the subject token")
		case !hasGranted && (reg == nil || len(reg.AuthorizationDetailsTypes) == 0):
			return refuse(d, "is granted by neither the subject token nor the client's registration")
		}
	}
	return checkRARTypes(reg, requested)
}

// exchangeAudience returns the aud of the new access token: every resource and
// audience the request names, or nil for the AS's default when it names none.
//
// A target must be one this AS issues tokens for. The other grants ignore
// `resource` when no allowlist is set, but an exchange is a request for a token
// that works at that target, so the client would get one that works somewhere
// else and nothing to tell it so. It is invalid_target instead (RFC 8693
// §2.2.2).
func (x *tokenExchanger) exchangeAudience(req *TokenExchangeRequest) ([]string, *GrantError) {
	allowed := x.resources
	if x.defaultAudience != "" {
		allowed = append(slices.Clone(allowed), x.defaultAudience)
	}
	if len(req.Resources) > 0 && len(allowed) == 0 {
		return nil, invalidTarget("this authorization server issues no tokens for resource " + req.Resources[0])
	}
	resources, gErr := checkResources(allowed, req.Resources)
	if gErr != nil {
		return nil, gErr
	}
	out := slices.Clone(resources)
	for _, a := range req.Audiences {
		// An audience is a name the client and AS agree on, so unlike a
		// resource it need not be a URI.
		if !slices.Contains(allowed, a) {
			return nil, invalidTarget("this authorization server issues no tokens for audience " + a)
		}
		if !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	return out, nil
}
