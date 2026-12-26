package didkey

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/json"
	"math/big"
	"strings"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	dcrecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// rawP256 is a plain ECDSA signature as r and s, whichever s came out.
func rawP256(t *testing.T, key *ecdsa.PrivateKey, hash []byte) []byte {
	t.Helper()
	r, s, err := ecdsa.Sign(rand.Reader, key, hash)
	require.NoError(t, err)
	return joinRS(r, s)
}

func rawSecp256k1(key *secp256k1.PrivateKey, hash []byte) []byte {
	sig := dcrecdsa.Sign(key, hash)
	r, s := sig.R(), sig.S()
	rb, sb := r.Bytes(), s.Bytes()
	return append(rb[:], sb[:]...)
}

func joinRS(r, s *big.Int) []byte {
	out := make([]byte, 64)
	r.FillBytes(out[:32])
	s.FillBytes(out[32:])
	return out
}

func TestSignerIdentity(t *testing.T) {
	for _, f := range families(t) {
		assert.Equal(t, f.alg, f.signer.Algorithm())
		assert.Equal(t, f.alg, f.pub.Algorithm())
	}
}

// crypto/ecdsa returns a high s for about half of all signatures, so 64
// signatures that all pass the low-S check mean the signer normalizes.
func TestSignersOutputLowS(t *testing.T) {
	for _, f := range families(t)[:2] {
		for i := range 64 {
			msg := []byte{byte(i)}
			sig, err := f.signer.SignDomain(context.Background(), DomainOp, msg)
			require.NoError(t, err)
			require.NoError(t, f.pub.VerifyDomain(DomainOp, msg, sig), "%s signature %d", f.alg, i)
		}
	}
}

// The ML-DSA signer is hedged: two signatures over the same bytes differ.
func TestMLDSASignerHedged(t *testing.T) {
	for _, f := range families(t)[2:] {
		a, err := f.signer.SignDomain(context.Background(), DomainOp, []byte("m"))
		require.NoError(t, err)
		b, err := f.signer.SignDomain(context.Background(), DomainOp, []byte("m"))
		require.NoError(t, err)
		assert.NotEqual(t, a, b, f.alg)
	}
}

func TestMLDSASigner44Refused(t *testing.T) {
	_, err := NewMLDSASigner(mustGen(t, mldsa.MLDSA44()))
	assert.ErrorContains(t, err, "ML-DSA-44 not accepted")
}

func TestECDSASignerRefusesP384(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	_, err = NewECDSASigner(key)
	assert.ErrorContains(t, err, "unsupported curve")
}

// An empty context is the JWS form, which a Signer never makes.
func TestSignerRefusesEmptyDomain(t *testing.T) {
	for _, f := range families(t) {
		sig, err := f.signer.SignDomain(context.Background(), "", []byte("m"))
		assert.Error(t, err, f.alg)
		assert.Empty(t, sig, f.alg)
		_, err = f.signer.SignDomain(context.Background(), strings.Repeat("d", 256), []byte("m"))
		assert.Error(t, err, f.alg)
	}
}

// A key that could not have been generated or parsed is an error, not a panic
// and not a signer whose signatures never verify.
func TestECDSASignerRefusesBrokenKey(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	// A P-224 point is not on P-256.
	p224, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	require.NoError(t, err)
	offCurve := p224.PublicKey
	offCurve.Curve = elliptic.P256()
	// One coordinate without the other.
	half := ecdsa.PublicKey{Curve: elliptic.P256()}
	require.NoError(t, json.Unmarshal([]byte(`{"X":1}`), &half))

	// with is key's private scalar beside another public key.
	with := func(key *ecdsa.PrivateKey, pub ecdsa.PublicKey) *ecdsa.PrivateKey {
		k := *key
		k.PublicKey = pub
		return &k
	}
	for name, broken := range map[string]*ecdsa.PrivateKey{
		"nil key":           nil,
		"zero key":          {},
		"no public point":   with(key, ecdsa.PublicKey{Curve: elliptic.P256()}),
		"half a point":      with(key, half),
		"off-curve point":   with(key, offCurve),
		"no private scalar": {PublicKey: key.PublicKey},
		"zero scalar":       {PublicKey: key.PublicKey, D: new(big.Int)},
		"another key's D":   with(other, key.PublicKey),
	} {
		assert.NotPanics(t, func() {
			s, err := NewECDSASigner(broken)
			assert.Error(t, err, name)
			assert.Nil(t, s, name)
		}, name)
	}
}

func TestMLDSASignerRefusesZeroKey(t *testing.T) {
	for name, broken := range map[string]*mldsa.PrivateKey{"nil key": nil, "zero key": {}} {
		assert.NotPanics(t, func() {
			s, err := NewMLDSASigner(broken)
			assert.Error(t, err, name)
			assert.Nil(t, s, name)
		}, name)
	}
}
