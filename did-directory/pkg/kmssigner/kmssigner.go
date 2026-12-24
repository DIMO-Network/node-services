// Package kmssigner is a didkey.Signer whose key lives in AWS KMS: an
// ML-DSA-65, ML-DSA-87, P-256 or secp256k1 signing key.
//
// KMS signs what it is given without seeing the message: the external mu for an
// ML-DSA key, a SHA-256 digest for an ECDSA key. Both are computed here, from
// the message and domain the caller passes, and KMS's answer is verified
// against the key's own public key before it is returned.
package kmssigner

import (
	"context"
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"

	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
)

// API is the part of the KMS client the signer uses; *kms.Client satisfies it.
type API interface {
	GetPublicKey(ctx context.Context, in *kms.GetPublicKeyInput, optFns ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error)
	Sign(ctx context.Context, in *kms.SignInput, optFns ...func(*kms.Options)) (*kms.SignOutput, error)
}

// callTimeout bounds each KMS call. The AWS SDK sets no read timeout, so a
// context without a deadline would let a stalled call block for good.
const callTimeout = 5 * time.Second

// The object identifiers of a secp256k1 SubjectPublicKeyInfo (RFC 5480), which
// crypto/x509 does not parse.
var (
	oidECPublicKey = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
	oidSecp256k1   = asn1.ObjectIdentifier{1, 3, 132, 0, 10}
)

type signer struct {
	api API
	// keyID is the ARN KMS named with the public key, so that repointing an
	// alias can't move later signatures to another key.
	keyID string
	pub   *didkey.PublicKey
}

// New returns a Signer for the KMS key keyID names (a key ID, ARN or alias).
// It fetches the public key once. A key that is not an ML-DSA-65, ML-DSA-87,
// P-256 or secp256k1 signing key is refused.
func New(ctx context.Context, api API, keyID string) (didkey.Signer, error) {
	call, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	out, err := api.GetPublicKey(call, &kms.GetPublicKeyInput{KeyId: &keyID})
	if err != nil {
		return nil, fmt.Errorf("get kms public key %s: %w", keyID, err)
	}
	pub, err := publicKey(out)
	if err != nil {
		return nil, fmt.Errorf("kms key %s: %w", keyID, err)
	}
	if out.KeyId == nil {
		return nil, fmt.Errorf("kms key %s: no key ARN returned", keyID)
	}
	return &signer{api: api, keyID: *out.KeyId, pub: pub}, nil
}

// publicKey returns the key out describes, refusing one whose spec, usage or
// public key is not what this signer can sign with.
func publicKey(out *kms.GetPublicKeyOutput) (*didkey.PublicKey, error) {
	var (
		alg   string
		parse = parsePKIX
	)
	switch out.KeySpec {
	case types.KeySpecMlDsa65:
		alg = didkey.AlgMLDSA65
	case types.KeySpecMlDsa87:
		alg = didkey.AlgMLDSA87
	case types.KeySpecEccNistP256:
		alg = didkey.AlgES256
	case types.KeySpecEccSecgP256k1:
		alg, parse = didkey.AlgES256K, parseSecp256k1
	default:
		return nil, fmt.Errorf("unsupported key spec %s", out.KeySpec)
	}
	pub, err := parse(out.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("parse %s public key: %w", out.KeySpec, err)
	}
	if pub.Algorithm() != alg {
		return nil, fmt.Errorf("public key is %s, but the key spec is %s", pub.Algorithm(), out.KeySpec)
	}
	want := signingAlgorithm(pub)
	if out.KeyUsage != types.KeyUsageTypeSignVerify || !slices.Contains(out.SigningAlgorithms, want) {
		return nil, fmt.Errorf("not a key that signs with %s (%s, %v)", want, out.KeyUsage, out.SigningAlgorithms)
	}
	return pub, nil
}

// parsePKIX parses a P-256 or ML-DSA SubjectPublicKeyInfo.
func parsePKIX(der []byte) (*didkey.PublicKey, error) {
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, err
	}
	switch k := parsed.(type) {
	case *ecdsa.PublicKey:
		return didkey.FromECDSA(k)
	case *mldsa.PublicKey:
		return didkey.FromMLDSA(k)
	default:
		return nil, fmt.Errorf("unsupported public key type %T", parsed)
	}
}

// parseSecp256k1 reads the point out of a secp256k1 SubjectPublicKeyInfo.
func parseSecp256k1(der []byte) (*didkey.PublicKey, error) {
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if rest, err := asn1.Unmarshal(der, &spki); err != nil || len(rest) != 0 {
		return nil, errors.New("malformed SubjectPublicKeyInfo")
	}
	var curve asn1.ObjectIdentifier
	if rest, err := asn1.Unmarshal(spki.Algorithm.Parameters.FullBytes, &curve); err != nil || len(rest) != 0 {
		return nil, errors.New("malformed curve identifier")
	}
	if !spki.Algorithm.Algorithm.Equal(oidECPublicKey) || !curve.Equal(oidSecp256k1) {
		return nil, fmt.Errorf("not a secp256k1 key: algorithm %s, curve %s", spki.Algorithm.Algorithm, curve)
	}
	point, err := secp256k1.ParsePubKey(spki.PublicKey.RightAlign())
	if err != nil {
		return nil, err
	}
	return didkey.FromSecp256k1(point), nil
}

func signingAlgorithm(pub *didkey.PublicKey) types.SigningAlgorithmSpec {
	if pub.IsPostQuantum() {
		return types.SigningAlgorithmSpecMlDsaShake256
	}
	return types.SigningAlgorithmSpecEcdsaSha256
}

func (s *signer) DIDKey() string    { return s.pub.DIDKey() }
func (s *signer) Algorithm() string { return s.pub.Algorithm() }

// SignDomain implements didkey.Signer.
func (s *signer) SignDomain(ctx context.Context, domain string, msg []byte) (string, error) {
	// didkey.Frame panics on these, and an empty domain would be the JWS form.
	if len(domain) == 0 || len(domain) > 255 {
		return "", fmt.Errorf("signature domain must be 1 to 255 bytes, got %d", len(domain))
	}
	in := &kms.SignInput{KeyId: &s.keyID, SigningAlgorithm: signingAlgorithm(s.pub)}
	if s.pub.IsPostQuantum() {
		mu, err := didkey.MLDSAMu(s.pub, domain, msg)
		if err != nil {
			return "", err
		}
		in.Message, in.MessageType = mu[:], types.MessageTypeExternalMu
	} else {
		digest := sha256.Sum256(didkey.Frame(domain, msg))
		in.Message, in.MessageType = digest[:], types.MessageTypeDigest
	}

	call, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	out, err := s.api.Sign(call, in)
	if err != nil {
		return "", fmt.Errorf("kms sign: %w", err)
	}
	raw := out.Signature
	if !s.pub.IsPostQuantum() {
		if raw, err = lowS(s.pub.Algorithm(), raw); err != nil {
			return "", fmt.Errorf("kms sign: %w", err)
		}
	}
	sig := base64.RawURLEncoding.EncodeToString(raw)
	if err := s.pub.VerifyDomain(domain, msg, sig); err != nil {
		return "", fmt.Errorf("kms signature does not verify under %s: %w", s.keyID, err)
	}
	return sig, nil
}

// lowS turns the DER signature KMS returns for an ECDSA key, with either s, into
// r ‖ s of 32 bytes each with the low s.
func lowS(alg string, der []byte) ([]byte, error) {
	var sig struct{ R, S *big.Int }
	if rest, err := asn1.Unmarshal(der, &sig); err != nil || len(rest) != 0 {
		return nil, errors.New("malformed DER signature")
	}
	if sig.R.Sign() <= 0 || sig.S.Sign() <= 0 || sig.R.BitLen() > 256 || sig.S.BitLen() > 256 {
		return nil, errors.New("signature component out of range")
	}
	raw := make([]byte, 64)
	sig.R.FillBytes(raw[:32])
	sig.S.FillBytes(raw[32:])
	return didkey.NormalizeLowS(alg, raw)
}
