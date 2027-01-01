package apiauth

import (
	"context"

	"github.com/panyam/oneauth/core"
)

// tokenExchanger implements TokenExchanger (RFC 8693 token exchange).
// Phase 1 supports two output types:
//
//   - requested_token_type=access_token (the default): a JWT subject_token
//     is traded for an access token, matching the legacy
//     APIAuth.handleTokenExchangeGrant.
//   - requested_token_type=id-jag: the subject_token is traded for an ID-JAG
//     assertion for the MCP Enterprise-Managed Authorization flow. Only
//     available when IDJAGIssuer is wired (opt-in); nil rejects id-jag
//     requests with invalid_request.
//
// The legacy APIAuth.handleTokenExchangeGrant (in token_exchange_grant.go)
// is preserved for the transition window so existing consumers keep
// working until they migrate to TokenEndpointHandler.
type tokenExchanger struct {
	trustedIssuers  []TrustedAssertionIssuer
	ownTokens       TokenValidator
	defaultAudience string
	defaultIssuer   string
	issuer          TokenIssuer
	idjagIssuer     IDJAGIssuer
	policy          TokenExchangePolicyFunc
	resources       []string
	appStore        core.AppRegistrationStore
	authenticator   ClientAuthenticator
}

// TokenExchangerConfig wires the dependencies the token-exchange grant
// needs. Build via NewTokenExchanger.
type TokenExchangerConfig struct {
	// TrustedIssuers lists upstream IdPs whose subject_tokens the grant
	// accepts. With none, and no OwnTokens, the grant is not configured.
	TrustedIssuers []TrustedAssertionIssuer

	// OwnTokens validates an access token this AS issued, and turns on
	// subject_token_type access_token. Nil refuses that type. It must accept
	// only tokens the AS signed itself (JWTValidatorConfig.OwnKeysOnly), and
	// must not check the audience, since the token may be for any resource.
	OwnTokens TokenValidator

	// DefaultAudience / DefaultIssuer supply the RFC 7523 §3 audience
	// fallback used when validating the subject_token and a
	// TrustedAssertionIssuer entry doesn't pin its own audience.
	DefaultAudience string
	DefaultIssuer   string

	// Issuer mints the access token for the access_token output path.
	// Required.
	Issuer TokenIssuer

	// IDJAGIssuer, when non-nil, opts the grant into
	// requested_token_type=id-jag issuance for the MCP EMA flow. Nil
	// (default) rejects id-jag requests — minting a cross-domain
	// authorization grant is off by default per #344.
	IDJAGIssuer IDJAGIssuer

	// AllowedResources are the resources and audiences an access token can
	// be exchanged for, besides DefaultAudience. Empty allows only that one.
	AllowedResources []string

	// Policy, when set, decides on every exchange that passed the built-in
	// checks. See TokenExchangePolicyFunc.
	Policy TokenExchangePolicyFunc

	// Authenticator authenticates the client, which every exchange
	// requires. Nil refuses them all.
	Authenticator ClientAuthenticator

	// AppStore supplies the client's registration, whose scope and
	// authorization_details_types limit the new token. It also says which
	// clients are public, and those can't exchange. Without it only the
	// subject token's own scopes can be granted.
	AppStore core.AppRegistrationStore
}

// NewTokenExchanger constructs a TokenExchanger.
func NewTokenExchanger(cfg TokenExchangerConfig) TokenExchanger {
	return &tokenExchanger{
		trustedIssuers:  cfg.TrustedIssuers,
		ownTokens:       cfg.OwnTokens,
		policy:          cfg.Policy,
		defaultAudience: cfg.DefaultAudience,
		defaultIssuer:   cfg.DefaultIssuer,
		issuer:          cfg.Issuer,
		idjagIssuer:     cfg.IDJAGIssuer,
		resources:       cfg.AllowedResources,
		appStore:        cfg.AppStore,
		authenticator:   cfg.Authenticator,
	}
}

// TokenExchange trades subject_token for the requested token type per
// RFC 8693. The access_token path matches the legacy
// APIAuth.handleTokenExchangeGrant; the id-jag path mints an ID-JAG for the
// MCP EMA flow.
func (x *tokenExchanger) TokenExchange(ctx context.Context, req *TokenExchangeRequest) (*TokenExchangeResponse, error) {
	if len(x.trustedIssuers) == 0 && x.ownTokens == nil {
		return nil, unsupportedGrantType("token-exchange grant not configured")
	}
	if req == nil {
		return nil, invalidRequest("request is required")
	}
	if req.SubjectToken == "" {
		return nil, invalidRequest("subject_token parameter required")
	}
	if req.SubjectTokenType == "" {
		return nil, invalidRequest("subject_token_type parameter required")
	}
	if gErr := x.checkTokenType("subject_token_type", req.SubjectTokenType); gErr != nil {
		return nil, gErr
	}

	if req.ActorToken == "" && req.ActorTokenType != "" {
		return nil, invalidRequest("actor_token_type without an actor_token")
	}
	if req.ActorToken != "" {
		if gErr := x.checkTokenType("actor_token_type", req.ActorTokenType); gErr != nil {
			return nil, gErr
		}
	}

	requestedType := req.RequestedTokenType
	if requestedType == "" {
		requestedType = TokenTypeAccessToken
	}
	if requestedType != TokenTypeAccessToken && requestedType != TokenTypeIDJAG {
		return nil, invalidRequest("only requested_token_type=" + TokenTypeAccessToken + " or " + TokenTypeIDJAG + " is supported")
	}

	clientID, reg, err := x.authenticateExchangeClient(ctx, req)
	if err != nil {
		return nil, err
	}

	subject, gErr := x.exchangeParty(ctx, "subject_token", req.SubjectToken, req.SubjectTokenType, clientID)
	if gErr != nil {
		return nil, gErr
	}

	actor, named, gErr := x.exchangeActor(ctx, req, subject, clientID)
	if gErr != nil {
		return nil, gErr
	}

	if err := core.ValidateAll(req.AuthorizationDetails); err != nil {
		return nil, &GrantError{Code: "invalid_authorization_details", Description: err.Error(), Status: 400}
	}

	scopes, gErr := exchangeScopes(reg, subject.scopes, subject.hasScopes, req.Scopes)
	if gErr != nil {
		return nil, gErr
	}
	if gErr := exchangeDetails(reg, subject.details, subject.hasDetails, req.AuthorizationDetails); gErr != nil {
		return nil, gErr
	}

	if requestedType == TokenTypeIDJAG {
		// The ID-JAG draft takes an identity assertion. An access token says
		// what its holder may do, not that the user just signed in.
		if subject.own {
			return nil, invalidRequest("requested_token_type=" + TokenTypeIDJAG + " needs an id_token or jwt subject_token")
		}
		if actor != nil {
			// The draft has no place for an actor in an ID-JAG, and dropping
			// it would hide who acted.
			return nil, invalidRequest("requested_token_type=" + TokenTypeIDJAG + " does not support an actor")
		}
		if gErr := x.checkPolicy(ctx, &TokenExchangePolicyRequest{
			ClientID: clientID, Subject: subject.subject, SubjectIssuer: subject.issuer, Scopes: scopes,
			Audience: req.Audiences, RequestedTokenType: requestedType, AuthorizationDetails: req.AuthorizationDetails,
		}); gErr != nil {
			return nil, gErr
		}
		return x.issueIDJAG(ctx, req, clientID, subject.subject, scopes)
	}

	audience, gErr := x.exchangeAudience(req)
	if gErr != nil {
		return nil, gErr
	}
	if len(audience) == 0 {
		// A token already limited to one resource stays limited to it, in
		// place of moving to the AS's default.
		audience = subject.audience
	}

	if gErr := x.checkPolicy(ctx, &TokenExchangePolicyRequest{
		ClientID: clientID, Subject: subject.subject, SubjectIssuer: subject.issuer, Scopes: scopes,
		Actor: actor, ActorAdded: req.ActorToken != "", ActorNamed: named,
		Audience: audience, RequestedTokenType: requestedType, AuthorizationDetails: req.AuthorizationDetails,
	}); gErr != nil {
		return nil, gErr
	}

	tok, err := x.issuer.CreateAccessToken(ctx, &CreateAccessTokenRequest{
		Subject:              subject.subject,
		ClientID:             clientID,
		Audience:             audience,
		Scopes:               scopes,
		AuthorizationDetails: req.AuthorizationDetails,
		Confirmation:         req.Confirmation,
		NotAfter:             subject.expiresAt,
		Actor:                actor,
	})
	if err != nil {
		return nil, serverError("failed to create token")
	}

	return &TokenExchangeResponse{Tokens: &core.TokenPair{
		AccessToken:          tok.Token,
		TokenType:            tok.TokenType,
		ExpiresIn:            tok.ExpiresIn,
		Scope:                core.JoinScopes(scopes),
		AuthorizationDetails: req.AuthorizationDetails,
		IssuedTokenType:      requestedType,
	}}, nil
}

// issueIDJAG handles requested_token_type=id-jag. Unlike the access_token
// path, audience is mandatory: it becomes the ID-JAG `aud` (the resource AS
// that will redeem it), so an ID-JAG with no target AS is not redeemable.
func (x *tokenExchanger) issueIDJAG(ctx context.Context, req *TokenExchangeRequest, clientID, subject string, scopes []string) (*TokenExchangeResponse, error) {
	if x.idjagIssuer == nil {
		return nil, invalidRequest("requested_token_type=" + TokenTypeIDJAG + " is not enabled (wire an IDJAGIssuer to opt in)")
	}
	if len(req.Audiences) == 0 {
		return nil, invalidRequest("audience parameter required for requested_token_type=" + TokenTypeIDJAG)
	}
	// An ID-JAG has one aud, the AS that redeems it, and one resource.
	if len(req.Audiences) > 1 || len(req.Resources) > 1 {
		return nil, invalidTarget("requested_token_type=" + TokenTypeIDJAG + " takes one audience and at most one resource")
	}
	var resource string
	if len(req.Resources) == 1 {
		resource = req.Resources[0]
	}

	// The authenticated client is the
	// ID-JAG `client_id` claim so the redeeming AS can bind the eventual
	// access token to the client the IdP vouched for.
	res, err := x.idjagIssuer.CreateIDJAG(ctx, &CreateIDJAGRequest{
		Subject:              subject,
		Audience:             req.Audiences[0],
		ClientID:             clientID,
		Scopes:               scopes,
		Resource:             resource,
		AuthorizationDetails: req.AuthorizationDetails,
	})
	if err != nil {
		return nil, serverError("failed to create id-jag")
	}

	// Non-access-token output: RFC 8693 §2.2.1 sets token_type=N_A because
	// an ID-JAG is redeemed, not presented as a bearer credential.
	return &TokenExchangeResponse{Tokens: &core.TokenPair{
		AccessToken:          res.Token,
		TokenType:            TokenTypeNA,
		ExpiresIn:            res.ExpiresIn,
		Scope:                core.JoinScopes(scopes),
		AuthorizationDetails: req.AuthorizationDetails,
		IssuedTokenType:      TokenTypeIDJAG,
	}}, nil
}

var _ TokenExchanger = (*tokenExchanger)(nil)
