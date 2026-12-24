package mirror_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/DIMO-Network/node-services/did-directory/pkg/operation"
	"github.com/stretchr/testify/require"
)

// newSigner returns a signer for a new P-256 key, and its did:key.
func newSigner(t testing.TB) (didkey.Signer, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	s, err := didkey.NewECDSASigner(key)
	require.NoError(t, err)
	return s, s.DIDKey()
}

// signOp signs op with s, in place, and returns it. Every operation a test in
// this package sends is signed here.
func signOp(t testing.TB, s didkey.Signer, op *did.Operation) *did.Operation {
	t.Helper()
	signed, err := operation.Sign(context.Background(), s, op.ToUnsigned())
	require.NoError(t, err)
	*op = *signed
	return op
}
