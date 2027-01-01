package apiauth

import (
	"bytes"
	"encoding/pem"

	"github.com/panyam/oneauth/keys"
)

// clientSecretMatches reports whether presented is rec's client secret. The
// KeyStore also holds public keys: the AS's own signing key, and the keys
// private_key_jwt clients register. Those are public, in the JWKS or the
// client's own documents, so they never match, whatever the client presents.
// An empty stored secret never matches either.
func clientSecretMatches(rec *keys.KeyRecord, presented string) bool {
	if rec == nil {
		return false
	}
	switch rec.Algorithm {
	case "", "HS256", "HS384", "HS512":
	default:
		return false
	}
	secret, ok := rec.Key.([]byte)
	if !ok || len(secret) == 0 {
		return false
	}
	// A record saved with no algorithm can still hold a public key.
	if block, _ := pem.Decode(bytes.TrimSpace(secret)); block != nil {
		return false
	}
	return constantTimeEqual(string(secret), presented)
}
