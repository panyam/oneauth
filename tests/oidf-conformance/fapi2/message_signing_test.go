package fapi2

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// The Message Signing plan is the Security Profile plan with signed request
// objects and JARM on, run with the same clients and config (mission 592).
//
// See: https://openid.net/specs/fapi-message-signing-2_0.html
func TestMessageSigningPlan_AddsSignedRequestsAndJARM(t *testing.T) {
	s := testSetup(t)
	p := MessageSigningPlan(s)
	assert.Equal(t, "fapi2-message-signing-final-test-plan", p.Name)

	want := PlanVariant()
	want["fapi_request_method"] = "signed_non_repudiation"
	want["fapi_response_mode"] = "jarm"
	assert.Equal(t, want, p.Variant)
	assert.Equal(t, PlanConfig(s), p.Config)
}
