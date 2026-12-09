package main

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// code_flow.jar (issue 338): discovery advertises request objects and
// their algorithms only when it's on, FAPI 2.0's algorithms under fapi2,
// and require_signed_request_object only when the server requires them.
//
// See: https://www.rfc-editor.org/rfc/rfc9101#section-10.5
func TestJARConfig(t *testing.T) {
	cfg := &Config{}
	cfg.CodeFlow.Enabled = true
	cfg.JWT.SigningAlg = "ES256"
	off := serverASMetadata(cfg, "https://as.example", true)
	assert.Nil(t, off.RequestParameterSupported)
	assert.Empty(t, off.RequestObjectSigningAlgValuesSupported)
	assert.Nil(t, jarConfig(cfg))

	cfg.CodeFlow.JAR.Enabled = true
	on := serverASMetadata(cfg, "https://as.example", true)
	require.NotNil(t, on.RequestParameterSupported)
	assert.True(t, *on.RequestParameterSupported)
	assert.Equal(t, []string{"RS256", "PS256", "ES256", "EdDSA"}, on.RequestObjectSigningAlgValuesSupported)
	assert.Nil(t, on.RequireSignedRequestObject)

	cfg.FAPI2 = true
	cfg.CodeFlow.JAR.RequireSignedRequestObject = true
	fapi := serverASMetadata(cfg, "https://as.example", true)
	assert.Equal(t, []string{"PS256", "ES256", "EdDSA"}, fapi.RequestObjectSigningAlgValuesSupported)
	require.NotNil(t, fapi.RequireSignedRequestObject)
	assert.True(t, *fapi.RequireSignedRequestObject)

	noCodeFlow := *cfg
	noCodeFlow.CodeFlow.Enabled = false
	assert.Nil(t, jarConfig(&noCodeFlow), "request objects need the code flow")
}
