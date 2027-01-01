package apiauth

import (
	"bytes"
	"encoding/json"
	"strings"

	"github.com/golang-jwt/jwt/v5"

	"github.com/panyam/oneauth/core"
)

// exchangeParty is what a verified subject_token or actor_token says.
type exchangeParty struct {
	subject string
	issuer  string

	scopes     []string
	hasScopes  bool
	details    []core.AuthorizationDetail
	hasDetails bool
}

// partyFromAssertion reads a JWT ValidateAssertion accepted.
func partyFromAssertion(claims jwt.MapClaims) (*exchangeParty, error) {
	p := &exchangeParty{}
	p.subject, _ = claims["sub"].(string)
	p.issuer, _ = claims["iss"].(string)
	p.scopes, p.hasScopes = claimedScopes(claims)
	if raw, ok := claims["authorization_details"]; ok {
		p.hasDetails = true
		if list, ok := raw.([]any); ok {
			p.details = parseAuthorizationDetailsFromClaims(list)
		}
	}
	return p, nil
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
