package kmssigner

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	dcrecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
)

const (
	alias = "alias/test"
	arn   = "arn:aws:kms:us-east-2:000000000000:key/test"
)

// fakeKMS holds one key in the process. Like KMS, it refuses a Sign whose
// message type, algorithm or message length don't fit the key.
type fakeKMS struct {
	spec types.KeySpec
	spki []byte
	// sign returns the signature KMS would answer with over in.Message.
	sign    func(message []byte) ([]byte, error)
	getOut  func(*kms.GetPublicKeyOutput)
	getErr  error
	signErr error

	signs     []*kms.SignInput
	deadlines []time.Duration
}

func (f *fakeKMS) bound(ctx context.Context) {
	left := time.Duration(-1)
	if d, ok := ctx.Deadline(); ok {
		left = time.Until(d)
	}
	f.deadlines = append(f.deadlines, left)
}

func (f *fakeKMS) GetPublicKey(ctx context.Context, in *kms.GetPublicKeyInput, _ ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error) {
	f.bound(ctx)
	if f.getErr != nil {
		return nil, f.getErr
	}
	if *in.KeyId != alias {
		return nil, fmt.Errorf("unknown key %s", *in.KeyId)
	}
	id := arn
	alg := types.SigningAlgorithmSpecEcdsaSha256
	if f.spec == types.KeySpecMlDsa44 || f.spec == types.KeySpecMlDsa65 || f.spec == types.KeySpecMlDsa87 {
		alg = types.SigningAlgorithmSpecMlDsaShake256
	}
	out := &kms.GetPublicKeyOutput{KeyId: &id, KeySpec: f.spec, KeyUsage: types.KeyUsageTypeSignVerify,
		PublicKey: f.spki, SigningAlgorithms: []types.SigningAlgorithmSpec{alg}}
	if f.getOut != nil {
		f.getOut(out)
	}
	return out, nil
}

func (f *fakeKMS) Sign(ctx context.Context, in *kms.SignInput, _ ...func(*kms.Options)) (*kms.SignOutput, error) {
	f.bound(ctx)
	f.signs = append(f.signs, in)
	if f.signErr != nil {
		return nil, f.signErr
	}
	// The ARN GetPublicKey named: an alias can be repointed.
	if *in.KeyId != arn {
		return nil, fmt.Errorf("sign by %s, not the key that was fetched", *in.KeyId)
	}
	typ, alg, size := types.MessageTypeDigest, types.SigningAlgorithmSpecEcdsaSha256, 32
	if f.spec == types.KeySpecMlDsa65 || f.spec == types.KeySpecMlDsa87 {
		typ, alg, size = types.MessageTypeExternalMu, types.SigningAlgorithmSpecMlDsaShake256, 64
	}
	if in.MessageType != typ || in.SigningAlgorithm != alg || len(in.Message) != size {
		return nil, fmt.Errorf("ValidationException: %s %s of %d bytes for %s", in.MessageType, in.SigningAlgorithm, len(in.Message), f.spec)
	}
	sig, err := f.sign(in.Message)
	if err != nil {
		return nil, err
	}
	return &kms.SignOutput{Signature: sig}, nil
}

func marshalPKIX(t *testing.T, pub any) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	require.NoError(t, err)
	return der
}

// secpSPKI is a SubjectPublicKeyInfo naming curve, which the standard library
// can't marshal for secp256k1.
func secpSPKI(t *testing.T, algorithm, curve asn1.ObjectIdentifier, point []byte) []byte {
	t.Helper()
	params, err := asn1.Marshal(curve)
	require.NoError(t, err)
	der, err := asn1.Marshal(struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}{
		pkix.AlgorithmIdentifier{Algorithm: algorithm, Parameters: asn1.RawValue{FullBytes: params}},
		asn1.BitString{Bytes: point, BitLength: 8 * len(point)},
	})
	require.NoError(t, err)
	return der
}

var (
	fakeOIDEC        = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
	fakeOIDSecp256k1 = asn1.ObjectIdentifier{1, 3, 132, 0, 10}
)

// highDER is r and s as KMS encodes them, with s forced above half of n.
func highDER(t *testing.T, r, s, n *big.Int) []byte {
	t.Helper()
	if s.Cmp(new(big.Int).Rsh(n, 1)) <= 0 {
		s = new(big.Int).Sub(n, s)
	}
	der, err := asn1.Marshal(struct{ R, S *big.Int }{r, s})
	require.NoError(t, err)
	return der
}

func fakeMLDSA(t *testing.T, params mldsa.Parameters, spec types.KeySpec) *fakeKMS {
	t.Helper()
	sk, err := mldsa.GenerateKey(params)
	require.NoError(t, err)
	return &fakeKMS{spec: spec, spki: marshalPKIX(t, sk.PublicKey()), sign: func(mu []byte) ([]byte, error) {
		return sk.Sign(nil, mu, crypto.MLDSAMu)
	}}
}

func fakeP256(t *testing.T) *fakeKMS {
	t.Helper()
	sk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return &fakeKMS{spec: types.KeySpecEccNistP256, spki: marshalPKIX(t, &sk.PublicKey), sign: func(digest []byte) ([]byte, error) {
		r, s, err := ecdsa.Sign(rand.Reader, sk, digest)
		if err != nil {
			return nil, err
		}
		return highDER(t, r, s, elliptic.P256().Params().N), nil
	}}
}

func fakeSecp256k1(t *testing.T) *fakeKMS {
	t.Helper()
	sk, err := secp256k1.GeneratePrivateKey()
	require.NoError(t, err)
	return &fakeKMS{spec: types.KeySpecEccSecgP256k1,
		spki: secpSPKI(t, fakeOIDEC, fakeOIDSecp256k1, sk.PubKey().SerializeUncompressed()),
		sign: func(digest []byte) ([]byte, error) {
			sig := dcrecdsa.Sign(sk, digest)
			r, s := sig.R(), sig.S()
			rb, sb := r.Bytes(), s.Bytes()
			return highDER(t, new(big.Int).SetBytes(rb[:]), new(big.Int).SetBytes(sb[:]), secp256k1.Params().N), nil
		}}
}

var fakes = map[string]func(*testing.T) *fakeKMS{
	didkey.AlgMLDSA65: func(t *testing.T) *fakeKMS { return fakeMLDSA(t, mldsa.MLDSA65(), types.KeySpecMlDsa65) },
	didkey.AlgMLDSA87: func(t *testing.T) *fakeKMS { return fakeMLDSA(t, mldsa.MLDSA87(), types.KeySpecMlDsa87) },
	didkey.AlgES256:   fakeP256,
	didkey.AlgES256K:  fakeSecp256k1,
}

func TestSignDomain(t *testing.T) {
	msg := make([]byte, 10_000) // over KMS's 4,096 byte RAW limit
	msg[0] = '{'
	for alg, newFake := range fakes {
		t.Run(alg, func(t *testing.T) {
			f := newFake(t)
			signer, err := New(context.Background(), f, alias)
			require.NoError(t, err)
			assert.Equal(t, alg, signer.Algorithm())

			pub, err := didkey.Decode(signer.DIDKey())
			require.NoError(t, err)
			assert.Equal(t, alg, pub.Algorithm())

			sig, err := signer.SignDomain(context.Background(), didkey.DomainOp, msg)
			require.NoError(t, err)
			// VerifyDomain refuses a high s, and the fake only returns one.
			require.NoError(t, pub.VerifyDomain(didkey.DomainOp, msg, sig))

			require.Len(t, f.signs, 1)
			in := f.signs[0]
			if pub.IsPostQuantum() {
				mu, err := didkey.MLDSAMu(pub, didkey.DomainOp, msg)
				require.NoError(t, err)
				assert.Equal(t, mu[:], in.Message)
				assert.Equal(t, types.MessageTypeExternalMu, in.MessageType)
				assert.Equal(t, types.SigningAlgorithmSpecMlDsaShake256, in.SigningAlgorithm)
			} else {
				digest := sha256.Sum256(didkey.Frame(didkey.DomainOp, msg))
				assert.Equal(t, digest[:], in.Message)
				assert.Equal(t, types.MessageTypeDigest, in.MessageType)
				assert.Equal(t, types.SigningAlgorithmSpecEcdsaSha256, in.SigningAlgorithm)
			}

			require.Len(t, f.deadlines, 2)
			for _, left := range f.deadlines {
				assert.Greater(t, left, 4*time.Second)
				assert.LessOrEqual(t, left, 5*time.Second)
			}
		})
	}
}

// A bad domain is refused before anything is sent to KMS.
func TestSignDomainRefusesBadDomain(t *testing.T) {
	for alg, newFake := range fakes {
		f := newFake(t)
		signer, err := New(context.Background(), f, alias)
		require.NoError(t, err)
		for _, domain := range []string{"", string(make([]byte, 256))} {
			assert.NotPanics(t, func() {
				sig, err := signer.SignDomain(context.Background(), domain, []byte("m"))
				assert.Error(t, err, alg)
				assert.Empty(t, sig, alg)
			}, alg)
		}
		assert.Empty(t, f.signs, alg)
	}
}

// What KMS answers is checked against the key it handed out, so a signature by
// any other key, or over anything else, is never returned.
func TestSignDomainVerifiesTheAnswer(t *testing.T) {
	for alg, newFake := range fakes {
		t.Run(alg, func(t *testing.T) {
			f := newFake(t)
			signer, err := New(context.Background(), f, alias)
			require.NoError(t, err)
			f.sign = newFake(t).sign // another key

			sig, err := signer.SignDomain(context.Background(), didkey.DomainOp, []byte("m"))
			assert.ErrorIs(t, err, didkey.ErrBadSignature)
			assert.Empty(t, sig)
		})
	}
}

func TestSignDomainErrors(t *testing.T) {
	der := func(r, s *big.Int) []byte {
		out, err := asn1.Marshal(struct{ R, S *big.Int }{r, s})
		require.NoError(t, err)
		return out
	}
	one, huge := big.NewInt(1), new(big.Int).Lsh(big.NewInt(1), 256)
	answers := map[string][]byte{
		"not DER":          []byte("nope"),
		"trailing bytes":   append(der(one, one), 0),
		"zero r":           der(new(big.Int), one),
		"negative s":       der(one, big.NewInt(-1)),
		"r over 32 bytes":  der(huge, one),
		"s over the order": der(one, elliptic.P256().Params().N),
	}
	f := fakeP256(t)
	signer, err := New(context.Background(), f, alias)
	require.NoError(t, err)
	for name, answer := range answers {
		f.sign = func([]byte) ([]byte, error) { return answer, nil }
		sig, err := signer.SignDomain(context.Background(), didkey.DomainOp, []byte("m"))
		assert.Error(t, err, name)
		assert.Empty(t, sig, name)
	}

	f.signErr = errors.New("throttled")
	sig, err := signer.SignDomain(context.Background(), didkey.DomainOp, []byte("m"))
	assert.ErrorIs(t, err, f.signErr)
	assert.Empty(t, sig)

	// An ML-DSA answer of the wrong length.
	m := fakes[didkey.AlgMLDSA65](t)
	signer, err = New(context.Background(), m, alias)
	require.NoError(t, err)
	m.sign = func([]byte) ([]byte, error) { return []byte(base64.StdEncoding.EncodeToString([]byte("short"))), nil }
	_, err = signer.SignDomain(context.Background(), didkey.DomainOp, []byte("m"))
	assert.ErrorIs(t, err, didkey.ErrBadSignature)
}

func TestNewRefuses(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	k1, err := secp256k1.GeneratePrivateKey()
	require.NoError(t, err)
	point := k1.PubKey().SerializeUncompressed()
	mldsa87 := fakes[didkey.AlgMLDSA87](t).spki

	with := func(f *fakeKMS, change func(*kms.GetPublicKeyOutput)) *fakeKMS {
		f.getOut = change
		return f
	}
	spki := func(f *fakeKMS, der []byte) *fakeKMS {
		f.spki = der
		return f
	}
	cases := map[string]*fakeKMS{
		"ML_DSA_44": fakeMLDSA(t, mldsa.MLDSA44(), types.KeySpecMlDsa44),
		"RSA_2048":  {spec: types.KeySpecRsa2048, spki: marshalPKIX(t, &rsaKey.PublicKey)},
		"P-384":     {spec: types.KeySpecEccNistP384, spki: marshalPKIX(t, &p384.PublicKey)},
		"encrypt usage": with(fakeP256(t), func(o *kms.GetPublicKeyOutput) {
			o.KeyUsage = types.KeyUsageTypeEncryptDecrypt
		}),
		"no signing algorithm": with(fakeP256(t), func(o *kms.GetPublicKeyOutput) { o.SigningAlgorithms = nil }),
		"no key id":            with(fakeP256(t), func(o *kms.GetPublicKeyOutput) { o.KeyId = nil }),
		// A public key that is not of the spec's kind.
		"ML_DSA_65 spec, 87 key":   spki(fakes[didkey.AlgMLDSA65](t), mldsa87),
		"ML_DSA_65 spec, EC key":   spki(fakes[didkey.AlgMLDSA65](t), fakeP256(t).spki),
		"P-256 spec, ML-DSA key":   spki(fakeP256(t), mldsa87),
		"P-256 spec, P-384 key":    spki(fakeP256(t), marshalPKIX(t, &p384.PublicKey)),
		"secp spec, P-256 key":     spki(fakeSecp256k1(t), fakeP256(t).spki),
		"secp spec, other curve":   spki(fakeSecp256k1(t), secpSPKI(t, fakeOIDEC, asn1.ObjectIdentifier{1, 3, 132, 0, 11}, point)),
		"secp spec, not EC":        spki(fakeSecp256k1(t), secpSPKI(t, asn1.ObjectIdentifier{1, 2, 3}, fakeOIDSecp256k1, point)),
		"secp spec, bad point":     spki(fakeSecp256k1(t), secpSPKI(t, fakeOIDEC, fakeOIDSecp256k1, point[:40])),
		"secp spec, trailing data": spki(fakeSecp256k1(t), append(secpSPKI(t, fakeOIDEC, fakeOIDSecp256k1, point), 0)),
		"secp spec, not DER":       spki(fakeSecp256k1(t), []byte("nope")),
		"KMS error":                {getErr: errors.New("access denied")},
	}
	for name, f := range cases {
		signer, err := New(context.Background(), f, alias)
		assert.Error(t, err, name)
		assert.Nil(t, signer, name)
	}
}
