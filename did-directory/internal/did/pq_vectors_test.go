package did

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/hex"
	"math/big"
	"os"
	"strings"
	"testing"

	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The vectors' P-256 signatures are those of RFC 6979, whose own test vector
// (A.2.5, SHA-256, "sample") this is. So a generator in any language comes to
// the same file.
func TestVectorP256IsRFC6979(t *testing.T) {
	raw, err := hex.DecodeString("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721")
	require.NoError(t, err)
	key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), raw)
	require.NoError(t, err)
	digest := sha256.Sum256([]byte("sample"))
	rs, err := signP256(key, digest[:])
	require.NoError(t, err)
	assert.Equal(t, "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716"+
		"f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8", hex.EncodeToString(rs))
}

// The two keys that package didkey has golden files for are the same keys here.
func TestPQVectorKeysAreTheGoldenOnes(t *testing.T) {
	golden := map[string]string{"PQ-A": "mldsa65-seed00.didkey", "PQ-C": "mldsa87-seed00.didkey"}
	for _, k := range pqVectorKeys {
		file, ok := golden[k.name]
		if !ok {
			continue
		}
		delete(golden, k.name)
		want, err := os.ReadFile("../../pkg/didkey/testdata/" + file)
		require.NoError(t, err)
		s, err := newVectorSigner(k.alg, k.private)
		require.NoError(t, err)
		assert.Equal(t, strings.TrimSpace(string(want)), s.DIDKey(), k.name)
	}
	assert.Empty(t, golden, "no such key")
}

// The case es256-low-s is there for a signer that has to turn s over. One whose
// s came out low by itself would test nothing.
func TestES256LowSCaseHadAHighS(t *testing.T) {
	f, err := GeneratePQVectors()
	require.NoError(t, err)
	for _, c := range f.Cases {
		if c.Name != "es256-low-s" {
			continue
		}
		op := c.Log[0].Op.Operation
		scalar, err := hex.DecodeString(vectorPhoneKeyHex)
		require.NoError(t, err)
		key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), scalar)
		require.NoError(t, err)
		m, err := op.SigningBytes()
		require.NoError(t, err)
		digest := sha256.Sum256(didkey.Frame(didkey.DomainOp, m))
		raw, err := signP256(key, digest[:])
		require.NoError(t, err)

		n := elliptic.P256().Params().N
		s := new(big.Int).SetBytes(raw[32:])
		assert.Equal(t, 1, s.Cmp(new(big.Int).Rsh(n, 1)), "s is above half the group order")
		new(big.Int).Sub(n, s).FillBytes(raw[32:])
		assert.Equal(t, b64(raw), op.Sig, "and the case has the other one")
		return
	}
	t.Fatal("no case es256-low-s")
}
