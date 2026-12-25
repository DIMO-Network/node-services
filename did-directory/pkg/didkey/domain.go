package didkey

import (
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/sha3"
	"errors"
	"fmt"
	"math/big"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"

	"github.com/DIMO-Network/node-services/did-directory/internal/b64url"
)

// The signature contexts of did:dimo. Every signature a DID's keys make over
// anything but a JWS names one of them, so a signature made for one purpose
// never verifies for another. ML-DSA takes the domain as its FIPS 204 context
// string; ECDSA signs the same framing (see Frame).
const (
	DomainOp         = "did:dimo/op/v1"         // registry operations
	DomainReceipt    = "did:dimo/receipt/v1"    // registry receipts
	DomainRegistry   = "did:dimo/registry/v1"   // registry entries, signed by a root key
	DomainSignIn     = "did:dimo/signin/v1"     // dauth sign-in challenges
	DomainRepo       = "did:dimo/repo/v1"       // org repository commits
	DomainCheckpoint = "did:dimo/checkpoint/v1" // registry checkpoints (reserved)
	DomainKeyProof   = "did:dimo/keyproof/v1"   // proof of possession of a key being committed to
	DomainCustody    = "did:dimo/custody/v1"    // custody acceptances
)

// The signature algorithms, as Algorithm names them and as an operation's alg
// field carries them. There is no other: ML-DSA-44 is refused.
const (
	AlgES256   = "ES256"
	AlgES256K  = "ES256K"
	AlgMLDSA65 = "ML-DSA-65"
	AlgMLDSA87 = "ML-DSA-87"
)

var (
	// ErrNonCanonical means a base64url field or an ECDSA signature is a
	// second spelling of a value that must have only one: it does not
	// re-encode to itself, or its s is above half the group order.
	ErrNonCanonical = b64url.ErrNonCanonical
	// ErrUnknownAlg means an algorithm name is none of the Alg constants.
	ErrUnknownAlg = errors.New("unknown signature algorithm")
	// ErrAlgMismatch means what was signed names another algorithm than the
	// key's, or names none.
	ErrAlgMismatch = errors.New("alg is not the key's algorithm")
	// ErrBadSignature means a signature has the wrong length for its
	// algorithm or does not verify.
	ErrBadSignature = errors.New("invalid signature")
)

// maxDomainLen is the longest context FIPS 204 allows: its length is one byte.
const maxDomainLen = 255

// CheckDomain refuses a domain that has no framing, which Frame would panic on.
// The empty one matters: an ML-DSA signature with an empty context is a JWS
// signature. A Signer outside this package calls it first.
func CheckDomain(domain string) error {
	if len(domain) == 0 || len(domain) > maxDomainLen {
		return fmt.Errorf("signature domain must be 1 to %d bytes, got %d", maxDomainLen, len(domain))
	}
	return nil
}

// Frame returns 0x00 ‖ u8(len(domain)) ‖ domain ‖ msg, which is FIPS 204's
// formatted message M′ for a signature over msg with domain as its context.
//
// ECDSA signs the SHA-256 of it. The leading zero byte keeps such a signature
// apart from one over a JSON document, a sign-in text or a JWS, none of which
// starts with that byte. Never hand a frame to an ML-DSA library: it builds
// this framing itself, from the message and the context.
//
// It panics when domain is empty or longer than 255 bytes. Domains are the
// constants above, so that is a programming error.
func Frame(domain string, msg []byte) []byte {
	if err := CheckDomain(domain); err != nil {
		panic("didkey: " + err.Error())
	}
	out := make([]byte, 0, 2+len(domain)+len(msg))
	out = append(out, 0x00, byte(len(domain)))
	out = append(out, domain...)
	return append(out, msg...)
}

// SignatureSize returns how many bytes a signature of alg has, before base64url:
// ErrUnknownAlg if there is no such algorithm.
func SignatureSize(alg string) (int, error) {
	switch alg {
	case AlgES256, AlgES256K:
		return 2 * coordSize, nil
	case AlgMLDSA65:
		return mldsa.MLDSA65().SignatureSize(), nil
	case AlgMLDSA87:
		return mldsa.MLDSA87().SignatureSize(), nil
	default:
		return 0, fmt.Errorf("%w: %q", ErrUnknownAlg, alg)
	}
}

// CheckSignature checks everything about a signature that needs no key: the
// algorithm is known (ErrUnknownAlg), sig is canonical base64url
// (ErrNonCanonical), it has the algorithm's length (ErrBadSignature), and an
// ECDSA s is at most half the group order (ErrNonCanonical), in that order. It
// returns the decoded bytes.
//
// With these rules an ECDSA signature has one valid form. Without them anyone
// could turn a stored signature into another valid one, and an operation into
// another with a different CID.
func CheckSignature(alg, sig string) ([]byte, error) {
	size, err := SignatureSize(alg)
	if err != nil {
		return nil, err
	}
	raw, err := b64url.Decode(sig)
	if err != nil {
		return nil, fmt.Errorf("decode signature: %w", err)
	}
	if len(raw) != size {
		return nil, fmt.Errorf("%w: %d bytes, %s needs %d", ErrBadSignature, len(raw), alg, size)
	}
	if n := curveOrder(alg); n != nil && isHighS(new(big.Int).SetBytes(raw[coordSize:]), n) {
		return nil, fmt.Errorf("%w: ECDSA s is above half the group order", ErrNonCanonical)
	}
	return raw, nil
}

// VerifyDomain checks sig, a signature over msg under domain, as a Signer
// makes it. The signature must pass CheckSignature for the key's algorithm; one
// that does and does not verify is ErrBadSignature.
//
// An empty domain is refused, never read as the JWS form. Use VerifyContext
// for a JWS.
func (k *PublicKey) VerifyDomain(domain string, msg []byte, sig string) error {
	if err := CheckDomain(domain); err != nil {
		return err
	}
	raw, err := CheckSignature(k.Algorithm(), sig)
	if err != nil {
		return err
	}
	if k.mldsa != nil {
		return k.verifyMLDSA(msg, raw, domain)
	}
	return k.verifyECDSA(sha256.Sum256(Frame(domain, msg)), raw)
}

// MLDSAMu returns μ, the 64 bytes a remote ML-DSA signer (AWS KMS with
// EXTERNAL_MU) signs in place of msg under domain:
//
//	tr = SHAKE256(public key, 64)    μ = SHAKE256(tr ‖ Frame(domain, msg), 64)
//
// A signature over μ is a signature over msg, and the bytes of μ show nothing
// of msg. So only the signer's own tool computes it, from a message it has
// shown to whoever approves the signature. Never accept a μ from elsewhere.
func MLDSAMu(k *PublicKey, domain string, msg []byte) ([64]byte, error) {
	var mu [64]byte
	if k.mldsa == nil {
		return mu, fmt.Errorf("%s keys have no ML-DSA message representative", k.Algorithm())
	}
	if err := CheckDomain(domain); err != nil {
		return mu, err
	}
	tr := sha3.SumSHAKE256(k.mldsa.Bytes(), 64)
	copy(mu[:], sha3.SumSHAKE256(append(tr, Frame(domain, msg)...), len(mu)))
	return mu, nil
}

// NormalizeLowS returns the form of an ECDSA signature that CheckSignature
// accepts: rs is r ‖ s, 32 bytes each, and an s above half the group order n
// becomes n - s, which verifies for the same key and message. Signers that
// return either form (AWS KMS, Turnkey, crypto/ecdsa) go through it. The input
// is not changed.
func NormalizeLowS(alg string, rs []byte) ([]byte, error) {
	n := curveOrder(alg)
	if n == nil {
		return nil, fmt.Errorf("low-S applies to %s and %s, not %q", AlgES256, AlgES256K, alg)
	}
	if len(rs) != 2*coordSize {
		return nil, fmt.Errorf("%w: %d bytes, %s needs %d", ErrBadSignature, len(rs), alg, 2*coordSize)
	}
	out := append([]byte(nil), rs...)
	s := new(big.Int).SetBytes(out[coordSize:])
	if s.Cmp(n) >= 0 {
		return nil, fmt.Errorf("%w: ECDSA s is not below the group order", ErrBadSignature)
	}
	if isHighS(s, n) {
		s.Sub(n, s).FillBytes(out[coordSize:])
	}
	return out, nil
}

// curveOrder returns the group order of an ECDSA algorithm's curve, and nil
// for any other algorithm.
func curveOrder(alg string) *big.Int {
	switch alg {
	case AlgES256:
		return elliptic.P256().Params().N
	case AlgES256K:
		return secp256k1.Params().N
	default:
		return nil
	}
}

// isHighS reports whether s > n/2. n is odd, so s = n/2 rounded down is the
// highest low s, and its other form, n - s, is one above it.
func isHighS(s, n *big.Int) bool {
	return s.Cmp(new(big.Int).Rsh(n, 1)) > 0
}
