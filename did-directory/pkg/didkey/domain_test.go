package didkey

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"math/big"
	"strings"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var allDomains = []string{
	DomainOp, DomainReceipt, DomainRegistry, DomainSignIn,
	DomainRepo, DomainCheckpoint, DomainKeyProof, DomainCustody,
}

// The framing prefix of every context, as the spec's table (§3.2) gives it.
func TestFramePrefixes(t *testing.T) {
	want := map[string]string{
		"did:dimo/op/v1":         "000e6469643a64696d6f2f6f702f7631",
		"did:dimo/receipt/v1":    "00136469643a64696d6f2f726563656970742f7631",
		"did:dimo/registry/v1":   "00146469643a64696d6f2f72656769737472792f7631",
		"did:dimo/signin/v1":     "00126469643a64696d6f2f7369676e696e2f7631",
		"did:dimo/repo/v1":       "00106469643a64696d6f2f7265706f2f7631",
		"did:dimo/checkpoint/v1": "00166469643a64696d6f2f636865636b706f696e742f7631",
		"did:dimo/keyproof/v1":   "00146469643a64696d6f2f6b657970726f6f662f7631",
		"did:dimo/custody/v1":    "00136469643a64696d6f2f637573746f64792f7631",
	}
	require.Len(t, allDomains, len(want))
	for _, d := range allDomains {
		require.Contains(t, want, d)
		assert.Equal(t, want[d], hex.EncodeToString(Frame(d, nil)), d)
	}

	msg := []byte(`{"a":1}`)
	assert.Equal(t, append(Frame(DomainOp, nil), msg...), Frame(DomainOp, msg))

	longest := Frame(strings.Repeat("d", 255), nil)
	assert.Equal(t, []byte{0x00, 0xff}, longest[:2])
	assert.Panics(t, func() { Frame("", msg) })
	assert.Panics(t, func() { Frame(strings.Repeat("d", 256), msg) })
}

// family is one signature algorithm: a signer, its public key, and unframed,
// which signs msg the JWS way (no context).
type family struct {
	alg      string
	signer   Signer
	pub      *PublicKey
	unframed func(msg []byte) string
}

func families(t *testing.T) []family {
	t.Helper()

	p, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	p256, err := NewECDSASigner(p)
	require.NoError(t, err)
	k, err := secp256k1.GeneratePrivateKey()
	require.NoError(t, err)

	out := []family{
		{alg: AlgES256, signer: p256, unframed: func(msg []byte) string {
			// Low-S, so that only the missing frame can refuse it.
			hash := sha256.Sum256(msg)
			rs, err := NormalizeLowS(AlgES256, rawP256(t, p, hash[:]))
			require.NoError(t, err)
			return encodeSig(rs)
		}},
		{alg: AlgES256K, signer: NewSecp256k1Signer(k), unframed: func(msg []byte) string {
			hash := sha256.Sum256(msg)
			return encodeSig(rawSecp256k1(k, hash[:]))
		}},
	}
	for alg, params := range map[string]mldsa.Parameters{AlgMLDSA65: mldsa.MLDSA65(), AlgMLDSA87: mldsa.MLDSA87()} {
		sk := mustGen(t, params)
		s, err := NewMLDSASigner(sk)
		require.NoError(t, err)
		out = append(out, family{alg: alg, signer: s, unframed: func(msg []byte) string {
			return signCtx(t, sk, msg, "")
		}})
	}
	for i := range out {
		out[i].pub, err = Decode(out[i].signer.DIDKey())
		require.NoError(t, err)
	}
	return out
}

func encodeSig(raw []byte) string { return base64.RawURLEncoding.EncodeToString(raw) }

func TestVerifyDomainAllFamilies(t *testing.T) {
	msg := []byte(`{"type":"plc_operation"}`)
	for _, f := range families(t) {
		t.Run(f.alg, func(t *testing.T) {
			sig, err := f.signer.SignDomain(context.Background(), DomainOp, msg)
			require.NoError(t, err)
			require.NoError(t, f.pub.VerifyDomain(DomainOp, msg, sig))

			for _, d := range allDomains[1:] {
				assert.ErrorIs(t, f.pub.VerifyDomain(d, msg, sig), ErrBadSignature, d)
			}
			assert.ErrorIs(t, f.pub.VerifyDomain(DomainOp, []byte("other"), sig), ErrBadSignature)

			// The JWS form and the framed form never stand in for each other.
			assert.Error(t, f.pub.VerifyContext(msg, sig, ""), "framed signature accepted as a JWS signature")
			jws := f.unframed(msg)
			require.NoError(t, f.pub.VerifyContext(msg, jws, ""))
			assert.ErrorIs(t, f.pub.VerifyDomain(DomainOp, msg, jws), ErrBadSignature)

			// Without a domain VerifyDomain would be the JWS form.
			assert.Error(t, f.pub.VerifyDomain("", msg, jws))
			assert.Error(t, f.pub.VerifyDomain(strings.Repeat("d", 256), msg, sig))
		})
	}
}

// A key of one family refuses another family's signature by its length or by
// verification, never by accepting it.
func TestVerifyDomainOtherKeys(t *testing.T) {
	msg := []byte("m")
	fams := families(t)
	for _, signer := range fams {
		sig, err := signer.signer.SignDomain(context.Background(), DomainOp, msg)
		require.NoError(t, err)
		for _, verifier := range fams {
			if verifier.alg == signer.alg {
				continue
			}
			assert.ErrorIs(t, verifier.pub.VerifyDomain(DomainOp, msg, sig), ErrBadSignature,
				"%s key, %s signature", verifier.alg, signer.alg)
		}
	}
}

func TestVerifyDomainMatchesSignDeterministic(t *testing.T) {
	msg := []byte(`{"type":"plc_operation"}`)
	for _, params := range []mldsa.Parameters{mldsa.MLDSA65(), mldsa.MLDSA87()} {
		sk := mustGen(t, params)
		pub, err := FromMLDSA(sk.PublicKey())
		require.NoError(t, err)

		direct, err := sk.SignDeterministic(msg, &mldsa.Options{Context: DomainOp})
		require.NoError(t, err)
		require.NoError(t, pub.VerifyDomain(DomainOp, msg, encodeSig(direct)))

		mu, err := MLDSAMu(pub, DomainOp, msg)
		require.NoError(t, err)
		external, err := sk.SignDeterministic(mu[:], crypto.MLDSAMu)
		require.NoError(t, err)
		assert.Equal(t, direct, external, params.String())

		_, err = MLDSAMu(pub, "", msg)
		assert.Error(t, err, "a mu with no domain is the JWS form")
	}

	for _, k := range canonicalKeys(t) {
		_, err := MLDSAMu(k, DomainOp, msg)
		assert.Error(t, err, "%s has no mu", k.Algorithm())
	}
}

// Half the group order of each curve, rounded down: the highest s accepted.
var halfOrders = map[string]string{
	AlgES256:  "7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8",
	AlgES256K: "7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0",
}

// order returns the group order n of alg's curve, 2 * halfOrders[alg] + 1.
func order(t *testing.T, alg string) *big.Int {
	t.Helper()
	half, ok := new(big.Int).SetString(halfOrders[alg], 16)
	require.True(t, ok)
	return half.Lsh(half, 1).Add(half, big.NewInt(1))
}

func TestLowS(t *testing.T) {
	msg := []byte("m")
	for _, f := range families(t)[:2] {
		t.Run(f.alg, func(t *testing.T) {
			sig, err := f.signer.SignDomain(context.Background(), DomainOp, msg)
			require.NoError(t, err)
			low, err := base64.RawURLEncoding.DecodeString(sig)
			require.NoError(t, err)

			// n - s is the other valid s for the same r.
			high := append([]byte(nil), low...)
			s := new(big.Int).SetBytes(low[32:])
			s.Sub(order(t, f.alg), s).FillBytes(high[32:])
			frame := Frame(DomainOp, msg)
			require.NoError(t, f.pub.VerifyContext(frame, encodeSig(high), ""), "the high-S form is valid ECDSA")
			assert.ErrorIs(t, f.pub.VerifyDomain(DomainOp, msg, encodeSig(high)), ErrNonCanonical)

			before := append([]byte(nil), high...)
			got, err := NormalizeLowS(f.alg, high)
			require.NoError(t, err)
			assert.Equal(t, low, got)
			assert.Equal(t, before, high, "the input is not changed")
			require.NoError(t, f.pub.VerifyDomain(DomainOp, msg, encodeSig(got)))

			got, err = NormalizeLowS(f.alg, low)
			require.NoError(t, err)
			assert.Equal(t, low, got, "a low s stays")

			// The boundary: s = floor(n/2) is low, one more is high and is
			// the other form of the boundary itself.
			half, err := hex.DecodeString(halfOrders[f.alg])
			require.NoError(t, err)
			atHalf := append(make([]byte, 32), half...)
			atHalf[31] = 1
			_, err = CheckSignature(f.alg, encodeSig(atHalf))
			assert.NoError(t, err)
			got, err = NormalizeLowS(f.alg, atHalf)
			require.NoError(t, err)
			assert.Equal(t, atHalf, got)

			above := append([]byte(nil), atHalf...)
			above[63]++
			_, err = CheckSignature(f.alg, encodeSig(above))
			assert.ErrorIs(t, err, ErrNonCanonical)
			got, err = NormalizeLowS(f.alg, above)
			require.NoError(t, err)
			assert.Equal(t, atHalf, got)

			// n itself and above is no scalar, so it has no other form.
			tooBig := append([]byte(nil), atHalf...)
			order(t, f.alg).FillBytes(tooBig[32:])
			_, err = NormalizeLowS(f.alg, tooBig)
			assert.ErrorIs(t, err, ErrBadSignature)
			_, err = NormalizeLowS(f.alg, low[:63])
			assert.ErrorIs(t, err, ErrBadSignature)
		})
	}
	_, err := NormalizeLowS(AlgMLDSA65, make([]byte, 64))
	assert.Error(t, err)
}

func TestCheckSignature(t *testing.T) {
	for _, alg := range []string{"ML-DSA-44", "", "es256", "none"} {
		// The algorithm comes first: these bytes are not base64url at all.
		_, err := CheckSignature(alg, "=")
		assert.ErrorIs(t, err, ErrUnknownAlg, "%q", alg)
		assert.NotErrorIs(t, err, ErrNonCanonical, "%q", alg)
	}

	sizes := map[string]int{AlgES256: 64, AlgES256K: 64, AlgMLDSA65: 3309, AlgMLDSA87: 4627}
	_, err := SignatureSize("ML-DSA-44")
	assert.ErrorIs(t, err, ErrUnknownAlg)
	for alg, size := range sizes {
		n, err := SignatureSize(alg)
		require.NoError(t, err, alg)
		assert.Equal(t, size, n, alg)
		raw := make([]byte, size)
		raw[0], raw[size-1] = 1, 1
		got, err := CheckSignature(alg, encodeSig(raw))
		require.NoError(t, err, alg)
		assert.Equal(t, raw, got, alg)

		for _, n := range []int{0, size - 1, size + 1} {
			_, err = CheckSignature(alg, encodeSig(make([]byte, n)))
			assert.ErrorIs(t, err, ErrBadSignature, "%s, %d bytes", alg, n)
			assert.NotErrorIs(t, err, ErrNonCanonical, "%s, %d bytes", alg, n)
		}

		good := encodeSig(raw)
		bad := map[string]string{
			"CRLF":    good[:10] + "\r\n" + good[10:],
			"padding": good + "==",
			// The encoding comes before the length.
			"padding, wrong length": good[:8] + "=",
		}
		// 64 and 4,627 bytes leave spare bits in the last character; 3,309 is
		// a multiple of three and leaves none.
		if size%3 != 0 {
			bad["trailing bits"] = good[:len(good)-1] + nextChar(good[len(good)-1])
		}
		for name, sig := range bad {
			_, err := CheckSignature(alg, sig)
			assert.ErrorIs(t, err, ErrNonCanonical, "%s, %s", alg, name)
		}
	}
}

// nextChar returns the base64url character whose value is one above c's, which
// sets the lowest spare bit when c is the last character of a canonical string.
func nextChar(c byte) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	return string(alphabet[strings.IndexByte(alphabet, c)+1])
}
