package crypto

import (
	"fmt"
)

// VerifySignature verifies a base64url signature over data against pub: r||s
// over the SHA-256 hash of data for P-256 and secp256k1, and the raw ML-DSA
// signature over data for ML-DSA keys.
func VerifySignature(pub *PublicKey, data []byte, sig string) error {
	return pub.Verify(data, sig)
}

// VerifyWithDIDKey verifies a signature using a did:key encoded public key.
func VerifyWithDIDKey(didKey string, data []byte, sig string) error {
	pub, err := DecodeDIDKey(didKey)
	if err != nil {
		return fmt.Errorf("decode did:key: %w", err)
	}

	return VerifySignature(pub, data, sig)
}
