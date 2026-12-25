package repo

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"testing"
	"time"

	dimocrypto "github.com/DIMO-Network/node-services/did-directory/internal/crypto"
	"github.com/DIMO-Network/node-services/did-directory/internal/optest"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	dcrecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// orgKey is an org key of one algorithm. jws signs as a JWS does: with no domain.
type orgKey struct {
	signer didkey.Signer
	jws    func(data []byte) string
}

func orgKeys(t *testing.T) map[string]orgKey {
	t.Helper()
	lowS := func(alg, sig string) string {
		raw, err := base64.RawURLEncoding.DecodeString(sig)
		require.NoError(t, err)
		raw, err = didkey.NormalizeLowS(alg, raw)
		require.NoError(t, err)
		return base64.RawURLEncoding.EncodeToString(raw)
	}
	keys := map[string]orgKey{}

	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	s, err := didkey.NewECDSASigner(p256)
	require.NoError(t, err)
	keys[didkey.AlgES256] = orgKey{s, func(data []byte) string {
		sig, err := dimocrypto.SignOperation(p256, data)
		require.NoError(t, err)
		return lowS(didkey.AlgES256, sig)
	}}

	k1, err := secp256k1.GeneratePrivateKey()
	require.NoError(t, err)
	keys[didkey.AlgES256K] = orgKey{didkey.NewSecp256k1Signer(k1), func(data []byte) string {
		hash := sha256.Sum256(data)
		sig := dcrecdsa.Sign(k1, hash[:])
		r, s := sig.R(), sig.S()
		rb, sb := r.Bytes(), s.Bytes()
		return base64.RawURLEncoding.EncodeToString(append(rb[:], sb[:]...))
	}}

	for alg, params := range map[string]mldsa.Parameters{didkey.AlgMLDSA65: mldsa.MLDSA65(), didkey.AlgMLDSA87: mldsa.MLDSA87()} {
		key, err := mldsa.GenerateKey(params)
		require.NoError(t, err)
		s, err := didkey.NewMLDSASigner(key)
		require.NoError(t, err)
		keys[alg] = orgKey{s, func(data []byte) string {
			raw, err := key.Sign(nil, data, &mldsa.Options{})
			require.NoError(t, err)
			return base64.RawURLEncoding.EncodeToString(raw)
		}}
	}
	return keys
}

func tagCommit() Commit {
	return Commit{
		DID: "did:dimo:org", Seq: 1, Rev: NewTID(), Op: OpCreate, Collection: "network.dimo.org.tag", RKey: "fleet",
		Record: json.RawMessage(`{"name":"Fleet"}`), CommittedAt: logStart,
	}
}

// A commit names its org key's algorithm and is signed under did:dimo/repo/v1,
// whichever of the four algorithms that is. It is that key's commit only in this
// form.
func TestCommitSignature(t *testing.T) {
	ctx := context.Background()
	for alg, key := range orgKeys(t) {
		t.Run(alg, func(t *testing.T) {
			didKey := key.signer.DIDKey()
			pub, err := didkey.Decode(didKey)
			require.NoError(t, err)

			c := tagCommit()
			c.Alg = "whatever the caller left there"
			require.NoError(t, Sign(ctx, keySigner{key.signer}, &c))
			assert.Equal(t, alg, c.Alg)
			require.NoError(t, Verify(&c, didKey))
			data, err := c.SigningBytes()
			require.NoError(t, err)
			assert.Contains(t, string(data), `"alg":"`+alg+`"`, "alg is signed")
			require.NoError(t, pub.VerifyDomain("did:dimo/repo/v1", data, c.Sig))

			cid, err := c.CID()
			require.NoError(t, err)
			other := c
			other.Alg = ""
			otherCID, err := other.CID()
			require.NoError(t, err)
			assert.NotEqual(t, cid, otherCID, "alg is in the CID")

			// What a host serves reads back as the same commit.
			raw, err := json.Marshal(Committed{Commit: c, CID: cid})
			require.NoError(t, err)
			var served Committed
			require.NoError(t, json.Unmarshal(raw, &served))
			got, err := VerifyNext(c.DID, 0, "", &served, SingleKey(didKey))
			require.NoError(t, err)
			assert.Equal(t, cid, got)

			// signed is c with sig made over its own bytes, once edit has changed them.
			signed := func(edit func(c *Commit), sign func(data []byte) string) *Commit {
				c := c
				edit(&c)
				data, err := c.SigningBytes()
				require.NoError(t, err)
				c.Sig = sign(data)
				return &c
			}
			under := func(domain string) func([]byte) string {
				return func(data []byte) string {
					sig, err := key.signer.SignDomain(ctx, domain, data)
					require.NoError(t, err)
					return sig
				}
			}
			same := func(*Commit) {}

			// The form commits had, and a JWS has: no domain. An ML-DSA key
			// makes it with an empty context.
			bare := signed(same, key.jws)
			require.NoError(t, pub.Verify(data, bare.Sig), "a good signature, with no domain")
			assert.ErrorIs(t, Verify(bare, didKey), didkey.ErrBadSignature)

			for _, domain := range []string{didkey.DomainOp, didkey.DomainSignIn, didkey.DomainCustody} {
				assert.ErrorIs(t, Verify(signed(same, under(domain)), didKey), didkey.ErrBadSignature, domain)
			}

			// An alg that isn't the key's, under a signature that is good over it.
			assert.ErrorIs(t, Verify(signed(func(c *Commit) { c.Alg = "" }, under(didkey.DomainRepo)), didKey), didkey.ErrAlgMismatch)
			for _, wrong := range []string{"ES256", "ES256K", "ML-DSA-65", "ML-DSA-87", "ML-DSA-44", "es256", "none"} {
				if wrong == alg {
					continue
				}
				renamed := signed(func(c *Commit) { c.Alg = wrong }, under(didkey.DomainRepo))
				assert.ErrorIs(t, Verify(renamed, didKey), didkey.ErrAlgMismatch, wrong)
				// alg is refused before anything is asked of the signature.
				renamed.Sig = "!"
				assert.ErrorIs(t, Verify(renamed, didKey), didkey.ErrAlgMismatch, wrong)
			}

			edited := c
			edited.RKey = "other"
			assert.ErrorIs(t, Verify(&edited, didKey), didkey.ErrBadSignature)
			unsigned := c
			unsigned.Sig = ""
			assert.ErrorContains(t, Verify(&unsigned, didKey), "not signed")
		})
	}
}

// Anyone can turn an ECDSA signature into the other valid one, with s at n - s,
// and the commit would get a second CID.
func TestCommitSignatureRefusesHighS(t *testing.T) {
	key := orgKeys(t)[didkey.AlgES256].signer
	c := tagCommit()
	require.NoError(t, Sign(context.Background(), keySigner{key}, &c))
	raw, err := base64.RawURLEncoding.DecodeString(c.Sig)
	require.NoError(t, err)
	s := new(big.Int).SetBytes(raw[32:])
	s.Sub(elliptic.P256().Params().N, s).FillBytes(raw[32:])
	c.Sig = base64.RawURLEncoding.EncodeToString(raw)
	assert.ErrorIs(t, Verify(&c, key.DIDKey()), didkey.ErrNonCanonical)
}

type brokenSigner struct{ keySigner }

func (brokenSigner) SignDomain(context.Context, string, string, []byte) (string, error) {
	return "", errors.New("no signature")
}

type keylessSigner struct{ keySigner }

func (keylessSigner) PublicKey(context.Context, string) (string, error) { return "did:key:zNope", nil }

func TestSignFailureLeavesTheCommit(t *testing.T) {
	c := tagCommit()
	want := c
	assert.ErrorContains(t, Sign(context.Background(), brokenSigner{keySigner{newKey(t)}}, &c), "no signature")
	assert.Equal(t, want, c)
	assert.ErrorContains(t, Sign(context.Background(), keylessSigner{keySigner{newKey(t)}}, &c), "decode")
	assert.Equal(t, want, c)
}

// An org moves its #dimo_org key from ES256 to ML-DSA-65. Its log verifies across
// the rotation, and around it commits by either key do, whichever is listed first.
func TestRotationToMLDSA(t *testing.T) {
	const did = "did:dimo:org"
	old := newKey(t)
	pq, _ := optest.NewPQSigner(t)
	rotation := logStart.Add(150 * time.Second)
	schedule := KeySchedule{{Key: old.DIDKey(), From: logStart.Add(-time.Hour)}, {Key: pq.DIDKey(), From: rotation}}

	log := signedLogKeys(t, did, old, old, old, pq, pq)
	_, err := VerifyLog(did, log, schedule)
	require.NoError(t, err)
	assert.Equal(t, didkey.AlgES256, log[2].Alg)
	assert.Equal(t, didkey.AlgMLDSA65, log[3].Alg)
	straddle := signedLogKeys(t, did, old, pq, old, pq, old)
	_, err = VerifyLog(did, straddle, schedule)
	require.NoError(t, err, "the clocks of the host and the registry differ")

	_, err = VerifyLog(did, log, SingleKey(pq.DIDKey()))
	assert.ErrorIs(t, err, didkey.ErrAlgMismatch, "the old key's commits aren't the new key's")
	_, err = VerifyLog(did, log[:3], SingleKey(newKey(t).DIDKey()))
	assert.ErrorIs(t, err, didkey.ErrBadSignature)

	// With both keys in force, a commit neither made is refused for what is
	// wrong with it. Only the key of its own algorithm could tell.
	both := map[string]KeySchedule{
		"old first": schedule,
		"new first": {{Key: pq.DIDKey(), From: logStart.Add(-time.Hour)}, {Key: old.DIDKey(), From: rotation}},
	}
	for name, keys := range both {
		t.Run(name, func(t *testing.T) {
			for alg, c := range map[string]Committed{"ES256": straddle[0], "ML-DSA-65": signedLogKeys(t, did, pq, pq, pq, pq, pq)[0]} {
				require.Equal(t, alg, c.Alg)
				_, err := VerifyNext(did, 0, "", &c, keys)
				require.NoError(t, err)

				edited := c
				edited.CommittedBy = "did:dimo:mallory"
				_, err = VerifyNext(did, 0, "", &edited, keys)
				assert.ErrorIs(t, err, didkey.ErrBadSignature, alg)
				assert.NotErrorIs(t, err, didkey.ErrAlgMismatch, alg)

				unnamed := c
				unnamed.Alg = "ES256K"
				_, err = VerifyNext(did, 0, "", &unnamed, keys)
				assert.ErrorIs(t, err, didkey.ErrAlgMismatch, alg)
			}
		})
	}
}
