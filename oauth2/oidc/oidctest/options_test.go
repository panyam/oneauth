package oidctest_test

import (
	"context"
	"net"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/panyam/oneauth/client"
	"github.com/panyam/oneauth/oauth2/oidc/oidctest"
)

// A fake on a listener of the caller's, with a base URL naming another
// host for that listener, names the base URL as its issuer and its
// endpoints' origin, and signs the person in there. An app outside the
// fake's host, such as one in a container, dials it at that URL.
func TestWithListenerAndBaseURL(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	base := "http://localhost:" + port
	iss := newIssuer(t, oidctest.WithListener(ln), oidctest.WithBaseURL(base+"/"))
	assert.Equal(t, base, iss.URL)

	meta, err := client.DiscoverASWithContext(context.Background(), base)
	require.NoError(t, err)
	assert.Equal(t, base, meta.Issuer)
	assert.True(t, strings.HasPrefix(meta.TokenEndpoint, base+"/"), meta.TokenEndpoint)

	iss.SignInAs("u-123")
	resp, back := authorize(t, iss, nil)
	require.Equal(t, http.StatusFound, resp.StatusCode)
	assert.Equal(t, base, back.Get("iss"))
	status, tok := redeem(t, iss, back.Get("code"), nil)
	require.Equal(t, http.StatusOK, status, tok)
	assert.Equal(t, "u-123", verify(t, iss, tok, "n-1").Subject)
}
