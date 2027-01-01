package core

// See: https://www.rfc-editor.org/rfc/rfc8693#section-4.1

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestActorFromClaim(t *testing.T) {
	decode := func(s string) any {
		var v any
		require.NoError(t, json.Unmarshal([]byte(s), &v))
		return v
	}
	nested := func(n int) any {
		var v any
		for range n {
			m := map[string]any{"sub": "svc"}
			if v != nil {
				m["act"] = v
			}
			v = m
		}
		return v
	}

	a, err := ActorFromClaim(decode(`{"sub":"desk","iss":"https://as","act":{"sub":"agent","client_id":"c1"}}`))
	require.NoError(t, err)
	assert.Equal(t, &Actor{Subject: "desk", Issuer: "https://as", Act: &Actor{Subject: "agent", ClientID: "c1"}}, a)
	assert.Equal(t, 2, a.Depth())

	a, err = ActorFromClaim(nil)
	require.NoError(t, err)
	assert.Nil(t, a)
	assert.Zero(t, a.Depth())

	a, err = ActorFromClaim(nested(MaxActorDepth))
	require.NoError(t, err)
	assert.Equal(t, MaxActorDepth, a.Depth())

	for name, claim := range map[string]any{
		"a string":              "agent",
		"a list":                []any{"agent"},
		"no sub":                map[string]any{"iss": "https://as"},
		"sub isn't a string":    map[string]any{"sub": 7},
		"nested with no sub":    map[string]any{"sub": "desk", "act": map[string]any{"iss": "x"}},
		"nested isn't an actor": map[string]any{"sub": "desk", "act": "agent"},
		"too many actors":       nested(MaxActorDepth + 1),
	} {
		_, err := ActorFromClaim(claim)
		assert.ErrorIs(t, err, ErrInvalidActor, name)
	}
}
