package refreshtokentest

import (
	"context"
	"testing"
	"time"

	"github.com/panyam/oneauth/core"
)

// TestCreateHonorsExpiry checks that a new refresh token expires after
// CreateRefreshTokenRequest.Expiry, that zero keeps the
// core.TokenExpiryRefreshToken default, and that rotation keeps the
// family's expiry rather than restarting it (issue 598).
func TestCreateHonorsExpiry(t *testing.T, factory Factory) {
	s := factory(t)
	ctx := context.Background()
	within := func(got time.Time, want time.Duration) {
		t.Helper()
		if d := time.Until(got) - want; d > time.Minute || d < -time.Minute {
			t.Errorf("ExpiresAt is %s away, want about %s", time.Until(got).Round(time.Second), want)
		}
	}

	def, err := s.CreateRefreshToken(ctx, &core.CreateRefreshTokenRequest{Subject: uniqueSubject(t, "default"), ClientID: "c"})
	if err != nil {
		t.Fatal(err)
	}
	within(def.Token.ExpiresAt, core.TokenExpiryRefreshToken)

	const month = 30 * 24 * time.Hour
	long, err := s.CreateRefreshToken(ctx, &core.CreateRefreshTokenRequest{Subject: uniqueSubject(t, "month"), ClientID: "c", Expiry: month})
	if err != nil {
		t.Fatal(err)
	}
	within(long.Token.ExpiresAt, month)
	got, err := s.GetRefreshToken(ctx, &core.GetRefreshTokenRequest{Token: long.Token.Token})
	if err != nil {
		t.Fatal(err)
	}
	within(got.Token.ExpiresAt, month)

	rotated, err := s.RotateRefreshToken(ctx, &core.RotateRefreshTokenRequest{OldToken: long.Token.Token})
	if err != nil {
		t.Fatal(err)
	}
	if !rotated.Token.ExpiresAt.Equal(got.Token.ExpiresAt) {
		t.Errorf("rotation moved ExpiresAt from %s to %s", got.Token.ExpiresAt, rotated.Token.ExpiresAt)
	}
}
