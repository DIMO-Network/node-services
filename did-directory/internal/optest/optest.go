// Package optest signs DID operations for tests.
package optest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"testing"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/DIMO-Network/node-services/did-directory/pkg/operation"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/stretchr/testify/require"
)

// NewSigner returns a signer for a new P-256 key, and its did:key.
func NewSigner(t testing.TB) (didkey.Signer, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	s, err := didkey.NewECDSASigner(key)
	require.NoError(t, err)
	return s, s.DIDKey()
}

// NewPQSigner returns a signer for a new ML-DSA-65 key, and its did:key.
func NewPQSigner(t testing.TB) (didkey.Signer, string) {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	s, err := didkey.NewMLDSASigner(key)
	require.NoError(t, err)
	return s, s.DIDKey()
}

// Sign signs op with s, in place, and returns it. It sets alg, so no test does.
func Sign(t testing.TB, s didkey.Signer, op *did.Operation) *did.Operation {
	t.Helper()
	signed, err := operation.Sign(context.Background(), s, op.ToUnsigned())
	require.NoError(t, err)
	*op = *signed
	return op
}

// VectorSigner returns the signer of a key of the golden vectors, from its alg and
// its private key as a vector file has them. For a secp256k1 or an ML-DSA key it
// always makes the one signature that the files have, where a registry's own signer
// is hedged.
func VectorSigner(t testing.TB, alg, private string) didkey.Signer {
	t.Helper()
	raw, err := hex.DecodeString(private)
	require.NoError(t, err)
	switch alg {
	case didkey.AlgES256:
		key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), raw)
		require.NoError(t, err)
		s, err := didkey.NewECDSASigner(key)
		require.NoError(t, err)
		return s
	case didkey.AlgES256K:
		return didkey.NewSecp256k1Signer(secp256k1.PrivKeyFromBytes(raw))
	case didkey.AlgMLDSA65, didkey.AlgMLDSA87:
		params := mldsa.MLDSA65()
		if alg == didkey.AlgMLDSA87 {
			params = mldsa.MLDSA87()
		}
		key, err := mldsa.NewPrivateKey(params, raw)
		require.NoError(t, err)
		s, err := didkey.NewMLDSASigner(key)
		require.NoError(t, err)
		return steadySigner{s, key}
	default:
		t.Fatalf("a vector key has the alg %q", alg)
		return nil
	}
}

// steadySigner is an ML-DSA signer that makes one signature for one message.
type steadySigner struct {
	didkey.Signer
	key *mldsa.PrivateKey
}

func (s steadySigner) SignDomain(_ context.Context, domain string, msg []byte) (string, error) {
	raw, err := s.key.SignDeterministic(msg, &mldsa.Options{Context: domain})
	return base64.RawURLEncoding.EncodeToString(raw), err
}
