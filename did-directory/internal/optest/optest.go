// Package optest signs DID operations for tests.
package optest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"testing"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/DIMO-Network/node-services/did-directory/pkg/operation"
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
