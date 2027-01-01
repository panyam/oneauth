package main

import (
	"context"
	"slices"

	"github.com/panyam/oneauth/apiauth"
)

// TokenExchangeConfig configures the RFC 8693 token exchange grant. The
// grant is on when OwnTokens is set or trusted_assertion_issuers lists an IdP.
// Every exchange needs a confidential client, and jwt.resources lists the
// servers a token can be exchanged for.
type TokenExchangeConfig struct {
	// OwnTokens lets a client exchange an access token this server issued to
	// it (OneAuthConfig.ExchangeOwnTokens). An agent that signed a user in
	// uses it to get a token for each server it calls.
	OwnTokens bool `yaml:"own_tokens"`

	// Agents are the client_ids that may act for a user. Such a client sends
	// its own client_credentials token as actor_token, and the new token
	// records it in act. Without an entry here, only a may_act claim in the
	// user's token lets a client act, and this server's tokens have none.
	Agents []string `yaml:"agents"`
}

// exchangeEnabled reports whether the config turns the token exchange grant on.
func exchangeEnabled(cfg *Config) bool {
	return cfg.TokenExchange.OwnTokens || len(cfg.TrustedAssertionIssuers) > 0
}

// exchangePolicy allows an exchange that adds no actor, or whose actor the
// user's token names. Any other actor must be the client itself, listed in
// token_exchange.agents. Nil when none are, so apiauth refuses.
func exchangePolicy(cfg *Config) apiauth.TokenExchangePolicyFunc {
	agents := cfg.TokenExchange.Agents
	if len(agents) == 0 {
		return nil
	}
	return func(_ context.Context, req *apiauth.TokenExchangePolicyRequest) (*apiauth.TokenExchangePolicyResponse, error) {
		ok := !req.ActorAdded || req.ActorNamed ||
			(req.Actor.Issuer == cfg.JWT.Issuer && req.Actor.Subject == req.ClientID && slices.Contains(agents, req.ClientID))
		resp := &apiauth.TokenExchangePolicyResponse{Allowed: ok}
		if !ok {
			resp.Reason = "this client may not act for a user"
		}
		return resp, nil
	}
}
