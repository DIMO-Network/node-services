package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"math/big"
	"net/http"
	"testing"

	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/DIMO-Network/node-services/did-directory/pkg/operation"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// signinKey is a key of one algorithm that a DID signs in with. bare signs as
// clients do that name no domain, which is also the form of a JWS.
type signinKey struct {
	didkey.Signer
	bare func(text string) string
}

func (k signinKey) under(t *testing.T, domain, text string) string {
	t.Helper()
	sig, err := k.SignDomain(context.Background(), domain, []byte(text))
	require.NoError(t, err)
	return sig
}

func (k signinKey) method(t *testing.T, id string) VerificationMethod {
	t.Helper()
	pub, err := didkey.Decode(k.DIDKey())
	require.NoError(t, err)
	return VerificationMethod{ID: id, PublicKeyMultibase: pub.Multibase()}
}

func signinKeys(t *testing.T) map[string]signinKey {
	t.Helper()
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	s, err := didkey.NewECDSASigner(p256)
	require.NoError(t, err)
	k1, err := secp256k1.GeneratePrivateKey()
	require.NoError(t, err)
	keys := map[string]signinKey{
		didkey.AlgES256:  {s, func(text string) string { return sign(t, p256, text) }},
		didkey.AlgES256K: {didkey.NewSecp256k1Signer(k1), func(text string) string { return signK1(t, k1, text) }},
	}
	for alg, params := range map[string]mldsa.Parameters{didkey.AlgMLDSA65: mldsa.MLDSA65(), didkey.AlgMLDSA87: mldsa.MLDSA87()} {
		key, err := mldsa.GenerateKey(params)
		require.NoError(t, err)
		s, err := didkey.NewMLDSASigner(key)
		require.NoError(t, err)
		keys[alg] = signinKey{s, func(text string) string {
			raw, err := key.Sign(nil, []byte(text), &mldsa.Options{})
			require.NoError(t, err)
			return base64.RawURLEncoding.EncodeToString(raw)
		}}
	}
	return keys
}

// A sign-in is a signature under did:dimo/signin/v1. An ECDSA key may still sign
// the bare text; an ML-DSA key, which no client signs in with that way, may not.
// Nothing signed for another purpose signs in, even over the very same bytes.
func TestVerifySignIn(t *testing.T) {
	ctx := context.Background()
	const text = "auth.test wants you to sign in as\n" + testDID
	for alg, key := range signinKeys(t) {
		t.Run(alg, func(t *testing.T) {
			v := &Verifier{Directory: &fakeDirectory{docs: map[string][]VerificationMethod{testDID: {
				key.method(t, testDID+"#signing"), key.method(t, testDID+"#dimo_org"),
			}}}}
			signIn := func(sig string) error {
				got, err := v.VerifySignIn(ctx, testDID, "signing", []byte(text), sig)
				if err == nil {
					assert.Equal(t, key.DIDKey(), got)
				} else {
					assert.Empty(t, got)
				}
				return err
			}
			framed, bare := key.under(t, "did:dimo/signin/v1", text), key.bare(text)
			require.NoError(t, signIn(framed))

			pub, err := didkey.Decode(key.DIDKey())
			require.NoError(t, err)
			require.NoError(t, pub.Verify([]byte(text), bare), "a good signature, with no domain")
			if pub.IsPostQuantum() {
				assert.ErrorIs(t, signIn(bare), didkey.ErrBadSignature)
			} else {
				assert.NoError(t, signIn(bare))
			}

			for _, domain := range []string{didkey.DomainOp, didkey.DomainRepo, didkey.DomainCustody, didkey.DomainKeyProof} {
				assert.ErrorIs(t, signIn(key.under(t, domain, text)), didkey.ErrBadSignature, domain)
			}
			assert.ErrorIs(t, signIn(key.under(t, didkey.DomainSignIn, text+" ")), didkey.ErrBadSignature)
			assert.Error(t, signIn(key.bare(text+" ")))
			assert.Error(t, signIn(""))

			_, err = v.VerifySignIn(ctx, testDID, "dimo_org", []byte(text), framed)
			assert.ErrorIs(t, err, ErrNoSuchKey, "the commit key signs nobody in")
			_, err = v.VerifySignIn(ctx, testDID, "wallet", []byte(text), framed)
			assert.ErrorIs(t, err, ErrNoSuchKey)
			_, err = v.VerifySignIn(ctx, "did:dimo:nobody", "signing", []byte(text), framed)
			assert.ErrorIs(t, err, ErrDIDNotFound)

			// A client assertion is a JWS, with no domain, and Verify is for that.
			require.NoError(t, v.Verify(ctx, testDID, "signing", []byte(text), bare))
			assert.Error(t, v.Verify(ctx, testDID, "signing", []byte(text), framed))
		})
	}
}

// The signature on a directory operation signs nobody in, even if the challenge
// were the operation's own bytes. Many a #signing key is a rotation key too, and
// every operation is public.
func TestOperationSignatureDoesNotSignIn(t *testing.T) {
	ctx := context.Background()
	for alg, key := range signinKeys(t) {
		t.Run(alg, func(t *testing.T) {
			op, err := operation.Sign(ctx, key, &operation.Unsigned{
				Type: operation.TypeCreate, RotationKeys: []string{key.DIDKey()}, VerificationMethods: map[string]string{"signing": key.DIDKey()},
			})
			require.NoError(t, err)
			signed, err := op.SigningBytes()
			require.NoError(t, err)
			pub, err := didkey.Decode(key.DIDKey())
			require.NoError(t, err)
			require.NoError(t, pub.VerifyDomain(didkey.DomainOp, signed, op.Sig))

			v := &Verifier{Directory: &fakeDirectory{docs: map[string][]VerificationMethod{testDID: {key.method(t, testDID+"#signing")}}}}
			_, err = v.VerifySignIn(ctx, testDID, "signing", signed, op.Sig)
			assert.ErrorIs(t, err, didkey.ErrBadSignature)
		})
	}
}

// The framed form has one encoding. The high-s twin of a signature is refused,
// and the refusal says why, not that the bare form didn't match either.
func TestVerifySignInRefusesFramedHighS(t *testing.T) {
	key := signinKeys(t)[didkey.AlgES256]
	raw, err := base64.RawURLEncoding.DecodeString(key.under(t, didkey.DomainSignIn, "text"))
	require.NoError(t, err)
	s := new(big.Int).SetBytes(raw[32:])
	s.Sub(elliptic.P256().Params().N, s).FillBytes(raw[32:])
	v := &Verifier{Directory: &fakeDirectory{docs: map[string][]VerificationMethod{testDID: {key.method(t, testDID+"#signing")}}}}
	_, err = v.VerifySignIn(context.Background(), testDID, "signing", []byte("text"), base64.RawURLEncoding.EncodeToString(raw))
	assert.ErrorIs(t, err, didkey.ErrNonCanonical)
}

// Over HTTP: every algorithm signs in with the framed form, for approve too when
// the key is a rotation key, and an ML-DSA key with no other.
func TestTokenFramedSignIn(t *testing.T) {
	for alg, key := range signinKeys(t) {
		t.Run(alg, func(t *testing.T) {
			e := newTestEnv(t)
			e.directory.docs[testDID] = []VerificationMethod{key.method(t, testDID+"#signing")}
			e.setRotationKeys(testDID, key.DIDKey())
			for name, c := range map[string]struct {
				sig  func(text string) string
				want int
			}{
				"framed":            {func(text string) string { return key.under(t, didkey.DomainSignIn, text) }, http.StatusOK},
				"as a commit":       {func(text string) string { return key.under(t, didkey.DomainRepo, text) }, http.StatusUnauthorized},
				"as an operation":   {func(text string) string { return key.under(t, didkey.DomainOp, text) }, http.StatusUnauthorized},
				"with no domain":    {key.bare, map[bool]int{true: http.StatusOK, false: http.StatusUnauthorized}[alg == didkey.AlgES256 || alg == didkey.AlgES256K]},
				"over another text": {func(text string) string { return key.under(t, didkey.DomainSignIn, text+" ") }, http.StatusUnauthorized},
			} {
				text, n := e.challengeFor(t, testDID, "read approve")
				status, body := e.redeem(t, e.holder, map[string]any{"nonce": n, "signature": c.sig(text)})
				assert.Equal(t, c.want, status, "%s: %v", name, body)
				if c.want != http.StatusOK {
					assert.Equal(t, "invalid_grant", body["error"], name)
				}
			}
		})
	}
}
