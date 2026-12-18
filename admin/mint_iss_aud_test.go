package admin_test

// Tests for MintResourceToken's WithIssuer and WithAudience options (issue 617).

import (
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"github.com/panyam/oneauth/admin"
)

func mintClaims(t *testing.T, custom map[string]any, opts ...admin.MintOption) jwt.MapClaims {
	t.Helper()
	tok, err := admin.MintResourceToken("alice", "copilot", []byte("k"), custom, []string{"read"}, nil, opts...)
	if err != nil {
		t.Fatalf("MintResourceToken: %v", err)
	}
	parsed, err := jwt.Parse(tok, func(*jwt.Token) (any, error) { return []byte("k"), nil })
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return parsed.Claims.(jwt.MapClaims)
}

func TestMintResourceToken_IssuerAndSingleAudience(t *testing.T) {
	c := mintClaims(t, nil, admin.WithIssuer("http://app"), admin.WithAudience("http://app/mcp"))
	if c["iss"] != "http://app" {
		t.Errorf("iss = %v, want http://app", c["iss"])
	}
	if c["aud"] != "http://app/mcp" {
		t.Errorf("aud = %#v, want the string http://app/mcp", c["aud"])
	}
}

func TestMintResourceToken_MultipleAudiences(t *testing.T) {
	c := mintClaims(t, nil, admin.WithAudience("http://a", "", "http://b"))
	aud, ok := c["aud"].([]any)
	if !ok || len(aud) != 2 || aud[0] != "http://a" || aud[1] != "http://b" {
		t.Errorf("aud = %#v, want [http://a http://b]", c["aud"])
	}
}

func TestMintResourceToken_EmptyOptionsLeaveClaimsOut(t *testing.T) {
	c := mintClaims(t, nil, admin.WithIssuer(""), admin.WithAudience("", ""))
	for _, k := range []string{"iss", "aud"} {
		if _, ok := c[k]; ok {
			t.Errorf("%s present (%v), want absent", k, c[k])
		}
	}
}

// customClaims still can't set iss or aud, with or without the options.
func TestMintResourceToken_OptionsBeatCustomClaims(t *testing.T) {
	c := mintClaims(t, map[string]any{"iss": "evil", "aud": "evil"},
		admin.WithIssuer("http://app"), admin.WithAudience("http://app/mcp"))
	if c["iss"] != "http://app" || c["aud"] != "http://app/mcp" {
		t.Errorf("iss=%v aud=%v, want the option values", c["iss"], c["aud"])
	}
}
