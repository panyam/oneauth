package core

import (
	"encoding/json"
	"errors"
	"fmt"
)

// MaxActorDepth is how many actors a delegation chain may hold. Each token
// exchange with an actor adds one, so without a limit a loop of services
// exchanging each other's tokens grows the token until no server takes it.
const MaxActorDepth = 8

// Actor is the RFC 8693 §4.1 `act` claim: who is acting for a token's subject.
// Say an agent calls the help desk for Maya. The token's sub is Maya, and its
// Actor is the agent.
//
// When the help desk then calls billing for Maya, the new token's Actor is the
// help desk, and Act is the agent before it. Only the outermost Actor is the
// current one. §4.1 says an access decision must not use the nested ones, which
// are there for the audit record.
type Actor struct {
	// Subject identifies the actor: an agent's or service's client_id, or a
	// user who acts for another user.
	Subject string `json:"sub"`

	// Issuer is who issued Subject. Two issuers can use one sub for
	// different parties, so compare both.
	Issuer string `json:"iss,omitempty"`

	// ClientID is the client the actor used, when that isn't Subject.
	ClientID string `json:"client_id,omitempty"`

	// Act is the actor before this one, or nil for the first.
	Act *Actor `json:"act,omitempty"`
}

// ErrInvalidActor is wrapped by ActorFromClaim for an `act` claim it can't
// read.
var ErrInvalidActor = errors.New("invalid act claim")

// Depth is how many actors the chain holds. A nil Actor has none.
func (a *Actor) Depth() int {
	n := 0
	for ; a != nil; a = a.Act {
		n++
	}
	return n
}

// ActorFromClaim reads an `act` claim as a JWT library decoded it. A nil claim
// is a token with no actor, and returns nil with no error. A claim that isn't
// an object, an actor anywhere in the chain with no sub, or a chain longer than
// MaxActorDepth wraps ErrInvalidActor. A caller about to issue a token from
// this one must refuse it on an error, or the new token loses who acted.
func ActorFromClaim(claim any) (*Actor, error) {
	if claim == nil {
		return nil, nil
	}
	raw, err := json.Marshal(claim)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidActor, err)
	}
	var a *Actor
	if err := json.Unmarshal(raw, &a); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidActor, err)
	}
	if a == nil {
		return nil, fmt.Errorf("%w: null", ErrInvalidActor)
	}
	if a.Depth() > MaxActorDepth {
		return nil, fmt.Errorf("%w: more than %d actors", ErrInvalidActor, MaxActorDepth)
	}
	for n := a; n != nil; n = n.Act {
		if n.Subject == "" {
			return nil, fmt.Errorf("%w: an actor has no sub", ErrInvalidActor)
		}
	}
	return a, nil
}
