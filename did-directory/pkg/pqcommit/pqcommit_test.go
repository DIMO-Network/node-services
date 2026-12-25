package pqcommit

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"slices"
	"strings"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/multiformats/go-multibase"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
)

// seq returns n bytes counting up from start.
func seq(start byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = start + byte(i)
	}
	return out
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func mldsaDIDKey(t *testing.T, params mldsa.Parameters, seed []byte) string {
	t.Helper()
	sk, err := mldsa.NewPrivateKey(params, seed)
	require.NoError(t, err)
	k, err := didkey.FromMLDSA(sk.PublicKey())
	require.NoError(t, err)
	return k.DIDKey()
}

const goldenCommit = "zQmXc3UgZybssckS5n2o5Q4ryuxPvB54EuQMdinoZL74BaK"

func TestCommitGolden(t *testing.T) {
	got, err := Commit(mldsaDIDKey(t, mldsa.MLDSA65(), seq(0x00, 32)), b64(seq(0x20, 32)))
	require.NoError(t, err)
	assert.Equal(t, goldenCommit, got)
	assert.Len(t, got, Len)
}

func TestCommitMLDSA87(t *testing.T) {
	got, err := Commit(mldsaDIDKey(t, mldsa.MLDSA87(), seq(0x00, 32)), b64(seq(0x20, 32)))
	require.NoError(t, err)
	assert.NoError(t, Validate([]string{got}))
}

func TestCommitRefusesClassicalKey(t *testing.T) {
	p, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	p256, err := didkey.Encode(&p.PublicKey)
	require.NoError(t, err)
	k, err := secp256k1.GeneratePrivateKey()
	require.NoError(t, err)

	for _, didKey := range []string{p256, didkey.FromSecp256k1(k.PubKey()).DIDKey(), "did:key:z", ""} {
		got, err := Commit(didKey, b64(seq(0x20, 32)))
		assert.Error(t, err, didKey)
		assert.Empty(t, got, didKey)
		assert.False(t, Opens([]string{goldenCommit}, didKey, b64(seq(0x20, 32))))
		_, _, ok := FindSalt(seq(0, 32), didKey, []string{goldenCommit})
		assert.False(t, ok)
	}
}

func TestCommitRefusesBadSalt(t *testing.T) {
	didKey := mldsaDIDKey(t, mldsa.MLDSA65(), seq(0x00, 32))
	canonical := b64(seq(0x20, 32))
	for name, salt := range map[string]string{
		"empty":         "",
		"31 bytes":      b64(seq(0x20, 31)),
		"33 bytes":      b64(seq(0x20, 33)),
		"padded":        canonical + "=",
		"line break":    canonical[:4] + "\n" + canonical[4:],
		"trailing bits": canonical[:len(canonical)-1] + "9",
	} {
		got, err := Commit(didKey, salt)
		assert.Error(t, err, name)
		assert.Empty(t, got, name)
		if salt != "" {
			assert.NotContains(t, err.Error(), salt, "%s: a salt is private", name)
		}
		assert.False(t, Opens([]string{goldenCommit}, didKey, salt), name)
	}
}

// encode is a commitment's spelling of a multihash, well formed or not.
func encode(t *testing.T, base multibase.Encoding, multihash []byte) string {
	t.Helper()
	s, err := multibase.Encode(base, multihash)
	require.NoError(t, err)
	return s
}

func TestValidate(t *testing.T) {
	digest := func(s string) []byte {
		d := sha256.Sum256([]byte(s))
		return append([]byte{0x12, 0x20}, d[:]...)
	}
	three := []string{
		encode(t, multibase.Base58BTC, digest("a")),
		encode(t, multibase.Base58BTC, digest("b")),
		encode(t, multibase.Base58BTC, digest("c")),
	}
	slices.Sort(three)
	fourth := encode(t, multibase.Base58BTC, digest("d"))
	four := append(slices.Clone(three), fourth)
	slices.Sort(four)
	one := three[0]

	for name, ok := range map[string][]string{
		"nil": nil, "empty": {}, "one": {one}, "two": three[:2], "three": three, "golden": {goldenCommit},
	} {
		assert.NoError(t, Validate(ok), name)
	}

	sum := sha512.Sum512([]byte("a"))
	sha512Code := encode(t, multibase.Base58BTC, append([]byte{0x13, 0x20}, sum[:32]...))
	longLength := encode(t, multibase.Base58BTC, append([]byte{0x12, 0x21}, sum[:32]...))
	require.Len(t, sha512Code, Len)
	require.Len(t, longLength, Len)

	for name, bad := range map[string][]string{
		"four":             four,
		"unsorted":         {three[1], three[0]},
		"duplicate":        {one, one},
		"46 characters":    {one[:46]},
		"48 characters":    {one + "1"},
		"multihash 0x13":   {sha512Code},
		"digest length 33": {longLength},
		"prefix u":         {"u" + one[1:]},
		// The same multihash in base64url, which is also 47 characters.
		"base64url": {encode(t, multibase.Base64url, digest("a"))},
		// The same bytes in another alphabet, and a leading "1", which adds a
		// zero byte in front.
		"base58flickr":           {encode(t, multibase.Base58Flickr, digest("a"))},
		"leading 1":              {"z1" + one[1:46]},
		"not base58":             {one[:46] + "0"},
		"bad entry after a good": {one, "z"},
	} {
		assert.ErrorIs(t, Validate(bad), ErrBadPQCommit, name)
	}
	// A long entry is refused on its length, before the quadratic base58 decode.
	assert.ErrorContains(t, Validate([]string{"z" + strings.Repeat("2", 1000)}), "1001 characters")
}

func TestOpens(t *testing.T) {
	didKey := mldsaDIDKey(t, mldsa.MLDSA65(), seq(0x00, 32))
	salt := b64(seq(0x20, 32))
	other := "zQm" + goldenCommit[3:46] + "1"

	assert.True(t, Opens([]string{goldenCommit}, didKey, salt))
	assert.True(t, Opens([]string{other, goldenCommit}, didKey, salt))
	assert.True(t, Opens([]string{goldenCommit, other}, didKey, salt))
	assert.False(t, Opens([]string{other}, didKey, salt))
	assert.False(t, Opens(nil, didKey, salt))
	assert.False(t, Opens([]string{goldenCommit}, didKey, b64(seq(0x21, 32))))
	assert.False(t, Opens([]string{goldenCommit}, mldsaDIDKey(t, mldsa.MLDSA65(), seq(0x01, 32)), salt))
}

func TestNewSalt(t *testing.T) {
	a, err := NewSalt()
	require.NoError(t, err)
	b, err := NewSalt()
	require.NoError(t, err)
	assert.NotEqual(t, a, b)
	raw, err := base64.RawURLEncoding.DecodeString(a)
	require.NoError(t, err)
	assert.Len(t, raw, SaltLen)
}

// derive is DeriveSalt for a seed that is one.
func derive(t *testing.T, seed []byte, i uint32) string {
	t.Helper()
	salt, err := DeriveSalt(seed, i)
	require.NoError(t, err)
	return salt
}

func TestDeriveSaltGolden(t *testing.T) {
	assert.Equal(t, "BcSlc3WHo3rdyiGlB_5cLrFCChp6D23tGZrdoPtzGW0", derive(t, seq(0, 32), 0))
	assert.Equal(t, "ptEPTWagFL_kFvAUwXy4d9qpytiQVIHSbfLBNC6b5RE", derive(t, seq(0, 32), 1))
}

// Anybody can derive the salts of a seed that is missing or cut short. Then the
// commitments hide nothing, and nobody would notice, so there are no such salts.
func TestASeedIs32Bytes(t *testing.T) {
	didKey := mldsaDIDKey(t, mldsa.MLDSA65(), seq(0, 32))
	for _, n := range []int{0, 1, 31, 33, 64} {
		seed := seq(0, n)
		salt, err := DeriveSalt(seed, 0)
		assert.ErrorContains(t, err, "not 32", n)
		assert.Empty(t, salt, n)

		// The commitment that the salt would have made.
		mac := hmac.New(sha256.New, seed)
		mac.Write(append([]byte(SaltTag), 0, 0, 0, 0))
		c, err := Commit(didKey, base64.RawURLEncoding.EncodeToString(mac.Sum(nil)))
		require.NoError(t, err)
		_, _, ok := FindSalt(seed, didKey, []string{c})
		assert.False(t, ok, n)
		for _, commits := range [][]string{nil, {goldenCommit}} {
			_, ok = NextIndex(seed, didKey, commits)
			assert.False(t, ok, n)
		}
	}
}

func TestFindSalt(t *testing.T) {
	seed := seq(0, 32)
	didKey := mldsaDIDKey(t, mldsa.MLDSA65(), seed)
	commit := func(i uint32) []string {
		c, err := Commit(didKey, derive(t, seed, i))
		require.NoError(t, err)
		return []string{goldenCommit, c}
	}

	for _, want := range []uint32{3, 65535} {
		i, salt, ok := FindSalt(seed, didKey, commit(want))
		require.True(t, ok, want)
		assert.Equal(t, want, i)
		assert.Equal(t, derive(t, seed, want), salt)
	}

	// Past the last index scanned.
	_, _, ok := FindSalt(seed, didKey, commit(65536))
	assert.False(t, ok)

	// A stranger's commitment, made with another seed.
	stranger, err := Commit(didKey, derive(t, seq(1, 32), 0))
	require.NoError(t, err)
	i, salt, ok := FindSalt(seed, didKey, []string{stranger})
	assert.False(t, ok)
	assert.Zero(t, i)
	assert.Empty(t, salt)
}

func TestNextIndex(t *testing.T) {
	seed := seq(0, 32)
	didKey := mldsaDIDKey(t, mldsa.MLDSA65(), seed)
	commits := func(indexes ...uint32) []string {
		out := []string{goldenCommit}
		for _, i := range indexes {
			c, err := Commit(didKey, derive(t, seed, i))
			require.NoError(t, err)
			out = append(out, c)
		}
		return out
	}
	next := func(want uint32, commits []string) {
		t.Helper()
		i, ok := NextIndex(seed, didKey, commits)
		assert.True(t, ok)
		assert.Equal(t, want, i)
	}
	next(0, nil)
	next(0, commits())
	next(1, commits(0))
	next(5, commits(4, 0)) // the ones between may have been used too
	next(65535, commits(65534))

	// FindSalt would not find the one after the last.
	_, ok := NextIndex(seed, didKey, commits(65535))
	assert.False(t, ok)
	// Nor is there one for a key that can't be committed to.
	_, ok = NextIndex(seed, "did:key:zNone", nil)
	assert.False(t, ok)
}
