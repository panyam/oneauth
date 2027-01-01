package apiauth_test

// The exchanged token works only at the target the client asked for.
//
// See:
//   - RFC 8693 §2.1, §2.2.2: https://www.rfc-editor.org/rfc/rfc8693#section-2.1
//   - RFC 8707 §2: https://www.rfc-editor.org/rfc/rfc8707#section-2
//   - oneauth issue 619

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/panyam/oneauth/apiauth"
)

func TestTokenExchange_Audience(t *testing.T) {
	const desk, billing = "https://desk.example/mcp", "https://billing.example/mcp"
	list := []string{desk, billing, "payroll"}
	for name, tc := range map[string]struct {
		allowed   []string
		resources []string
		audiences []string
		want      any // aud, or nil when refused
	}{
		"resource":                           {list, []string{desk}, nil, desk},
		"audience":                           {list, nil, []string{desk}, desk},
		"the same target both ways":          {list, []string{desk}, []string{desk}, desk},
		"two targets":                        {list, []string{desk}, []string{billing}, []any{desk, billing}},
		"repeated audience":                  {list, nil, []string{desk, billing}, []any{desk, billing}},
		"audience that isn't a URI":          {list, nil, []string{"payroll"}, "payroll"},
		"resource that isn't a URI":          {list, []string{"payroll"}, nil, nil},
		"not on the list":                    {list, []string{"https://other.example"}, nil, nil},
		"one of two not on the list":         {list, nil, []string{desk, "https://other.example"}, nil},
		"resource with no list":              {nil, []string{desk}, nil, nil},
		"audience with no list":              {nil, nil, []string{desk}, nil},
		"the default audience, with no list": {nil, []string{"https://oneauth-test/api/token"}, nil, "https://oneauth-test/api/token"},
		"none asked gets the default":        {list, nil, nil, "https://oneauth-test/api/token"},
	} {
		t.Run(name, func(t *testing.T) {
			env := newJwtBearerTestEnvWith(t, func(c *apiauth.OneAuthConfig) { c.AllowedResources = tc.allowed })
			form := url.Values{
				"grant_type": {apiauth.TokenExchangeGrantType}, "subject_token": {env.mintAssertion(t, nil)},
				"subject_token_type": {apiauth.TokenTypeJWT}, "resource": tc.resources, "audience": tc.audiences,
			}
			asExchangeClient(form)
			status, body := postForm(t, env.apiAuth, form)
			if tc.want == nil {
				assert.Equal(t, http.StatusBadRequest, status)
				assert.Equal(t, "invalid_target", body["error"])
				assert.Empty(t, body["access_token"])
				return
			}
			require.Equal(t, http.StatusOK, status, body)
			_, claims := parseUnverified(t, body["access_token"].(string))
			assert.Equal(t, tc.want, claims["aud"])
		})
	}
}

func TestTokenExchange_IDJAG_RefusesSeveralAudiences(t *testing.T) {
	e := newIDJAGEnv(t)
	form := url.Values{
		"grant_type": {apiauth.TokenExchangeGrantType}, "subject_token": {e.mintIDToken(t)},
		"subject_token_type": {apiauth.TokenTypeIDToken}, "requested_token_type": {apiauth.TokenTypeIDJAG},
		"audience": {e.rsASIssuer, "https://another-as.example"}, "client_id": {e.mcpClientID}, "client_secret": {exchangeSecret},
	}
	status, body := postForm(t, e.idpAuth, form)
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "invalid_target", body["error"])
}
