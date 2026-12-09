package fapi2

import (
	"context"
	"fmt"
	"net/http"

	"github.com/panyam/oneauth/tests/oidf-conformance/oidfplan"
)

// Prepare signs up s.User and registers both of s.Clients with the server
// at serverURL, filling in each client's ID and key.
func Prepare(ctx context.Context, hc *http.Client, serverURL string, s *Setup) error {
	if err := oidfplan.SignUp(ctx, hc, serverURL, s.User); err != nil {
		return fmt.Errorf("sign up the browser user: %w", err)
	}
	for i := range s.Clients {
		key, err := clientKey(i)
		if err != nil {
			return err
		}
		reg := RegistrationRequest(key, ClientRedirectURI(s.HarnessURL, s.Alias, i), s.Scope)
		if s.SignedRequests {
			reg["require_signed_request_object"] = true
		}
		id, _, err := oidfplan.Register(ctx, hc, serverURL, reg)
		if err != nil {
			return fmt.Errorf("register client %d: %w", i+1, err)
		}
		s.Clients[i] = RegisteredClient{ID: id, Key: key}
	}
	return nil
}

// clientKey is the key for the plan's client number i: PS256 for the
// first, ES256 for the second (see ClientKey).
func clientKey(i int) (ClientKey, error) {
	if i == 0 {
		return NewRSAClientKey()
	}
	return NewClientKey()
}

// Plan is the harness plan for s, ready for oidfplan.RunPlan.
func Plan(s Setup) oidfplan.Plan {
	return oidfplan.Plan{Name: PlanName, Variant: PlanVariant(), Config: PlanConfig(s)}
}

// MessageSigningPlan is the FAPI 2.0 Message Signing plan for s: the same
// clients, config and browser automation as Plan, under
// MessageSigningPlanName and MessageSigningVariant.
func MessageSigningPlan(s Setup) oidfplan.Plan {
	return oidfplan.Plan{Name: MessageSigningPlanName, Variant: MessageSigningVariant(), Config: PlanConfig(s)}
}
