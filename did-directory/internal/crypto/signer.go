package crypto

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
)

// SignOperation signs the given data bytes with the private key using ECDSA-SHA256.
// Returns a base64url-encoded signature (r || s, each 32 bytes zero-padded).
//
// This is the form of an ES256 JWS, with no domain. Everything else a DID's key
// signs is signed by a didkey.Signer, under a domain that says what it is for.
func SignOperation(key *ecdsa.PrivateKey, data []byte) (string, error) {
	hash := sha256.Sum256(data)

	r, s, err := ecdsa.Sign(rand.Reader, key, hash[:])
	if err != nil {
		return "", fmt.Errorf("ecdsa sign: %w", err)
	}

	// Determine byte size from the curve order.
	byteSize := (key.Curve.Params().BitSize + 7) / 8

	// Encode as fixed-size r || s.
	sig := make([]byte, 2*byteSize)
	rBytes := r.Bytes()
	sBytes := s.Bytes()

	copy(sig[byteSize-len(rBytes):byteSize], rBytes)
	copy(sig[2*byteSize-len(sBytes):], sBytes)

	return base64.RawURLEncoding.EncodeToString(sig), nil
}
