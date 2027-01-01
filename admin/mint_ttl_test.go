package admin_test

// Tests for MintResourceToken's WithTTL option (issue 619).

import (
	"testing"
	"time"

	"github.com/panyam/oneauth/admin"
	"github.com/stretchr/testify/assert"
)

func TestMintResourceToken_WithTTL(t *testing.T) {
	for name, tc := range map[string]struct {
		opts []admin.MintOption
		want time.Duration
	}{
		"no option":              {nil, admin.DefaultMintTTL},
		"shorter":                {[]admin.MintOption{admin.WithTTL(2 * time.Minute)}, 2 * time.Minute},
		"longer":                 {[]admin.MintOption{admin.WithTTL(time.Hour)}, time.Hour},
		"zero keeps default":     {[]admin.MintOption{admin.WithTTL(0)}, admin.DefaultMintTTL},
		"negative keeps default": {[]admin.MintOption{admin.WithTTL(-time.Minute)}, admin.DefaultMintTTL},
		"the last one wins":      {[]admin.MintOption{admin.WithTTL(time.Hour), admin.WithTTL(time.Minute)}, time.Minute},
	} {
		t.Run(name, func(t *testing.T) {
			c := mintClaims(t, nil, tc.opts...)
			assert.Equal(t, tc.want.Seconds(), c["exp"].(float64)-c["iat"].(float64))
		})
	}
}
