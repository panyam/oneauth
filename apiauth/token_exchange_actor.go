package apiauth

import (
	"context"
	"log"

	"github.com/panyam/oneauth/core"
)

// TokenExchangePolicyFunc decides whether a token exchange may go ahead. It
// runs after the built-in checks, on every exchange, so it can only narrow what
// they allow, with one exception: when the subject token has no may_act claim,
// nothing built in says who may act for its subject. The policy decides, and
// without a policy the answer is no.
//
// Say agents act for users of the help desk only:
//
//	func(ctx context.Context, req *apiauth.TokenExchangePolicyRequest) (*apiauth.TokenExchangePolicyResponse, error) {
//		ok := req.Actor == nil || slices.Equal(req.Audience, []string{"https://desk.example/mcp"})
//		return &apiauth.TokenExchangePolicyResponse{Allowed: ok}, nil
//	}
//
// An error means the policy couldn't decide. The exchange fails with
// server_error, and the error goes to the log, not to the client. A nil
// response refuses.
type TokenExchangePolicyFunc func(ctx context.Context, req *TokenExchangePolicyRequest) (*TokenExchangePolicyResponse, error)

// TokenExchangePolicyRequest is the token about to be issued.
type TokenExchangePolicyRequest struct {
	// ClientID is the authenticated client asking.
	ClientID string

	// Subject and SubjectIssuer identify the user, or other principal, the
	// token is about.
	Subject       string
	SubjectIssuer string

	// Actor is who will act for Subject, with any earlier actors nested in
	// it. Nil when Subject acts alone.
	Actor *core.Actor

	// ActorAdded says this request's actor_token added the outermost actor.
	// It is false when Actor comes from the subject token.
	ActorAdded bool

	// ActorNamed says the subject token's may_act claim names the added
	// actor.
	ActorNamed bool

	// Audience is the new token's aud. Empty means the AS's default.
	Audience []string

	Scopes               []string
	AuthorizationDetails []core.AuthorizationDetail
	RequestedTokenType   string
}

// TokenExchangePolicyResponse is the policy's decision.
type TokenExchangePolicyResponse struct {
	Allowed bool

	// Reason goes to the client in error_description when Allowed is false.
	Reason string
}

// exchangeActor returns the new token's act claim, and whether the subject
// token names the actor. With no actor_token the actor is whoever the subject
// token already has, so exchanging a token never hides who acted before.
//
// The actor is refused when the subject token has a may_act claim that doesn't
// name it (RFC 8693 §4.4), and when it has no such claim and no policy is set.
func (x *tokenExchanger) exchangeActor(ctx context.Context, req *TokenExchangeRequest, subject *exchangeParty, clientID string) (*core.Actor, bool, *GrantError) {
	if req.ActorToken == "" {
		return subject.act, false, nil
	}
	p, gErr := x.exchangeParty(ctx, "actor_token", req.ActorToken, req.ActorTokenType, clientID)
	if gErr != nil {
		return nil, false, gErr
	}
	if p.act != nil {
		// Someone acting for the actor is a second chain, and act can hold
		// only one.
		return nil, false, invalidRequest("actor_token: the actor must act for itself, but the token has an act claim")
	}
	named := subject.mayAct != nil
	if named && !mayActNames(subject.mayAct, p) {
		return nil, false, invalidRequest("the subject token does not allow this actor")
	}
	if !named && x.policy == nil {
		return nil, false, invalidRequest("this server does not allow the actor to act for the subject")
	}
	actor := &core.Actor{Subject: p.subject, Issuer: p.issuer, Act: subject.act}
	if p.clientID != p.subject {
		actor.ClientID = p.clientID
	}
	if actor.Depth() > core.MaxActorDepth {
		return nil, false, invalidRequest("the delegation chain is too long")
	}
	return actor, named, nil
}

// mayActNames reports whether a may_act claim names p. §4.4 lets the claim
// hold any members that identify the actor. Each one must match, and a member
// this AS doesn't know can't be checked, so it refuses. A claim with no sub
// names nobody in particular.
func mayActNames(claim any, p *exchangeParty) bool {
	m, ok := claim.(map[string]any)
	if !ok || m["sub"] == nil {
		return false
	}
	known := map[string]string{"sub": p.subject, "iss": p.issuer, "client_id": p.clientID}
	for name, v := range m {
		want, ok := known[name]
		if got, isString := v.(string); !ok || !isString || got == "" || got != want {
			return false
		}
	}
	return true
}

// checkPolicy asks the policy about the token, when there is one.
func (x *tokenExchanger) checkPolicy(ctx context.Context, req *TokenExchangePolicyRequest) *GrantError {
	if x.policy == nil {
		return nil
	}
	resp, err := x.policy(ctx, req)
	if err != nil {
		log.Printf("token exchange policy: client %q: %v", req.ClientID, err)
		return serverError("could not decide on the exchange")
	}
	if resp == nil || !resp.Allowed {
		reason := "the exchange is not allowed by policy"
		if resp != nil && resp.Reason != "" {
			reason = resp.Reason
		}
		return invalidRequest(reason)
	}
	return nil
}
