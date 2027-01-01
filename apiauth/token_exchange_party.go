package apiauth

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/panyam/oneauth/core"
)

// exchangeParty is what a verified subject_token or actor_token says.
type exchangeParty struct {
	subject  string
	issuer   string
	clientID string

	scopes     []string
	hasScopes  bool
	details    []core.AuthorizationDetail
	hasDetails bool

	// act is who already acts for the subject, and mayAct the token's
	// may_act claim, nil when it has none.
	act    *core.Actor
	mayAct any

	// own marks an access token this AS issued. audience and expiresAt are
	// set only for one: the new token keeps within both.
	own       bool
	audience  []string
	expiresAt time.Time
}

// checkTokenType refuses a token type the exchange can't validate. param is
// the request parameter it came in.
func (x *tokenExchanger) checkTokenType(param, typ string) *GrantError {
	var types []string
	if len(x.trustedIssuers) > 0 {
		types = append(types, TokenTypeJWT, TokenTypeIDToken)
	}
	if x.ownTokens != nil {
		types = append(types, TokenTypeAccessToken)
	}
	if !slices.Contains(types, typ) {
		return invalidRequest(param + " must be one of " + strings.Join(types, ", "))
	}
	return nil
}

// exchangeParty validates a subject_token or actor_token and reads it. param
// says which, for the error. Every refusal is invalid_request, which RFC 8693
// §2.2.2 requires for a token that is invalid or unacceptable.
//
// A jwt or id_token comes from a trusted issuer and names this AS as its
// audience, so the issuer meant it to be presented here. An access token says
// nothing like that: it may be one the client received as a resource server.
// So the client must be who the token was issued to, or be named in its aud.
// Otherwise any API a user calls could trade the user's token for one that
// works elsewhere.
func (x *tokenExchanger) exchangeParty(ctx context.Context, param, token, typ, clientID string) (*exchangeParty, *GrantError) {
	if typ != TokenTypeAccessToken {
		claims, _, err := ValidateAssertion(x.trustedIssuers, x.defaultAudience, x.defaultIssuer, token)
		if err != nil {
			return nil, invalidRequest(param + ": " + err.Error())
		}
		p := partyFromAssertion(claims)
		if p.act, err = core.ActorFromClaim(claims["act"]); err != nil {
			return nil, invalidRequest(param + ": " + err.Error())
		}
		p.mayAct = claims["may_act"]
		return p, nil
	}
	resp, err := x.ownTokens.ValidateToken(ctx, &ValidateTokenRequest{Token: token})
	if err != nil || resp == nil || resp.Info == nil {
		return nil, invalidRequest(param + ": not a valid access token from this server")
	}
	info := resp.Info
	if info.ClientID != clientID && !slices.Contains(info.Audience, clientID) {
		return nil, invalidRequest(param + ": the access token was not issued to this client or for it")
	}
	act, err := core.ActorFromClaim(info.CustomClaims["act"])
	if err != nil {
		return nil, invalidRequest(param + ": " + err.Error())
	}
	return &exchangeParty{
		act: act, mayAct: info.CustomClaims["may_act"],
		subject: info.Subject, issuer: x.defaultIssuer, clientID: info.ClientID,
		scopes: info.Scopes, hasScopes: true,
		details: info.AuthorizationDetails, hasDetails: true,
		own: true, audience: info.Audience, expiresAt: info.ExpiresAt,
	}, nil
}

// partyFromAssertion reads a JWT ValidateAssertion accepted.
func partyFromAssertion(claims jwt.MapClaims) *exchangeParty {
	p := &exchangeParty{}
	p.subject, _ = claims["sub"].(string)
	p.issuer, _ = claims["iss"].(string)
	p.clientID = tokenClientID(claims)
	p.scopes, p.hasScopes = claimedScopes(claims)
	if raw, ok := claims["authorization_details"]; ok {
		p.hasDetails = true
		if list, ok := raw.([]any); ok {
			p.details = parseAuthorizationDetailsFromClaims(list)
		}
	}
	return p
}

// claimedScopes reads the scopes an upstream token lists, and whether it lists
// any. Issuers disagree on the claim: RFC 9068 §2.2.3 has `scope`, a
// space-separated string, oneauth and others a `scopes` list, and Entra ID
// `scp`. A claim in another shape counts as an empty list, so a token can't
// escape its limit by being malformed.
func claimedScopes(claims jwt.MapClaims) ([]string, bool) {
	for _, name := range []string{"scope", "scopes", "scp"} {
		raw, ok := claims[name]
		if !ok {
			continue
		}
		var out []string
		switch v := raw.(type) {
		case string:
			out = strings.Fields(v)
		case []any:
			for _, e := range v {
				if s, ok := e.(string); ok {
					out = append(out, s)
				}
			}
		}
		return out, true
	}
	return nil, false
}

// sameDetail reports whether two authorization_details are the same JSON
// object, ignoring member order.
func sameDetail(a, b core.AuthorizationDetail) bool {
	x, errX := canonicalJSON(a)
	y, errY := canonicalJSON(b)
	return errX == nil && errY == nil && bytes.Equal(x, y)
}

func canonicalJSON(d core.AuthorizationDetail) ([]byte, error) {
	raw, err := json.Marshal(d)
	if err != nil {
		return nil, err
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, err
	}
	return json.Marshal(v)
}
