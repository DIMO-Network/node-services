// Package didkey encodes and decodes did:key identifiers and the multikey
// publicKeyMultibase values a DID document carries, and makes and verifies
// signatures with them. P-256, secp256k1, ML-DSA-65 and ML-DSA-87 are
// supported. It is the one place the directory, the org host, dauth and any
// offline verifier agree on what a key in a DID document is.
//
// Signer and VerifyDomain are the did:dimo form: every signature names what it
// is for (the Domain constants) and has one valid encoding. Verify and
// VerifyContext are the primitive a JWS needs: unframed, and with either ECDSA
// s accepted. Every did:dimo signature must be checked with VerifyDomain.
package didkey

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	dcrecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/multiformats/go-multibase"
	"github.com/multiformats/go-multicodec"
)

// Multicodec prefixes for key types.
const (
	codecP256Pub   = multicodec.P256Pub      // 0x1200
	codecSecp256k1 = multicodec.Secp256k1Pub // 0xe7
)

// Multicodec codes for ML-DSA public keys. go-multicodec has no constants for
// them yet. ML-DSA-44 (0x1210) is deliberately not accepted.
const (
	CodecMLDSA65 = multicodec.Code(0x1211)
	CodecMLDSA87 = multicodec.Code(0x1212)
)

// Size in bytes of a coordinate, and of each half of a signature, on both
// supported curves.
const coordSize = 32

// MaxLength is the longest did:key string Decode reads. A did:key of either
// classical curve is 57 bytes; an ML-DSA-87 did:key is about 3,550 bytes.
// base58 decoding is quadratic in the input length, so anything longer is
// refused before it is decoded.
const MaxLength = 3600

// didKeyPrefix starts every did:key string.
const didKeyPrefix = "did:key:"

// PublicKey is a verification key on one of the curves did:key supports.
// P-256 keys are held as the standard library's ecdsa.PublicKey; secp256k1
// keys are held in the decred library's native form, since the standard
// library only implements the NIST curves. ML-DSA keys are held as the
// standard library's mldsa.PublicKey. Exactly one key field is set.
type PublicKey struct {
	codec multicodec.Code
	p256  *ecdsa.PublicKey
	k1    *secp256k1.PublicKey
	mldsa *mldsa.PublicKey
}

// FromMLDSA wraps a standard library ML-DSA-65 or ML-DSA-87 key. ML-DSA-44 is
// rejected.
func FromMLDSA(pub *mldsa.PublicKey) (*PublicKey, error) {
	switch pub.Parameters() {
	case mldsa.MLDSA65():
		return &PublicKey{codec: CodecMLDSA65, mldsa: pub}, nil
	case mldsa.MLDSA87():
		return &PublicKey{codec: CodecMLDSA87, mldsa: pub}, nil
	default:
		return nil, fmt.Errorf("%s not accepted", pub.Parameters())
	}
}

// Algorithm returns the JOSE-style name of the key's signature algorithm:
// ES256, ES256K, ML-DSA-65 or ML-DSA-87.
func (k *PublicKey) Algorithm() string {
	switch k.codec {
	case codecP256Pub:
		return AlgES256
	case codecSecp256k1:
		return AlgES256K
	case CodecMLDSA65:
		return AlgMLDSA65
	case CodecMLDSA87:
		return AlgMLDSA87
	default:
		panic(fmt.Sprintf("didkey: public key has unknown codec 0x%x", uint64(k.codec)))
	}
}

// IsPostQuantum reports whether the key is a post-quantum (ML-DSA) key.
func (k *PublicKey) IsPostQuantum() bool { return k.mldsa != nil }

// FromECDSA wraps a standard library P-256 key. Other curves are rejected.
func FromECDSA(pub *ecdsa.PublicKey) (*PublicKey, error) {
	if pub.Curve != elliptic.P256() {
		return nil, fmt.Errorf("unsupported curve: %v", pub.Curve.Params().Name)
	}
	return &PublicKey{codec: codecP256Pub, p256: pub}, nil
}

// FromSecp256k1 wraps a decred secp256k1 key.
func FromSecp256k1(pub *secp256k1.PublicKey) *PublicKey {
	return &PublicKey{codec: codecSecp256k1, k1: pub}
}

// Codec returns the multicodec that identifies the key's curve in did:key.
func (k *PublicKey) Codec() multicodec.Code { return k.codec }

// Compressed returns the 33-byte SEC 1 compressed encoding of the point, or
// for an ML-DSA key its raw public key encoding.
func (k *PublicKey) Compressed() []byte {
	switch k.codec {
	case CodecMLDSA65, CodecMLDSA87:
		return k.mldsa.Bytes()
	case codecP256Pub:
		// Bytes never fails for a P-256 key that came through FromECDSA.
		uncompressed, err := k.p256.Bytes()
		if err != nil {
			panic("didkey: P-256 key is not encodable: " + err.Error())
		}
		out := make([]byte, 1+coordSize)
		out[0] = 0x02 | uncompressed[2*coordSize]&1
		copy(out[1:], uncompressed[1:1+coordSize])
		return out
	case codecSecp256k1:
		return k.k1.SerializeCompressed()
	default:
		panic(fmt.Sprintf("didkey: public key has unknown codec 0x%x", uint64(k.codec)))
	}
}

// Multibase returns the base58btc multibase encoding of the multicodec prefix
// and the key bytes (the compressed point for P-256 and secp256k1, the raw
// public key for ML-DSA), which is the did:key identifier without its prefix.
func (k *PublicKey) Multibase() string {
	multikey := append(multicodecVarint(uint64(k.codec)), k.Compressed()...)
	// Encode only fails for an unknown base, and this one is fixed.
	encoded, err := multibase.Encode(multibase.Base58BTC, multikey)
	if err != nil {
		panic("didkey: multibase encode: " + err.Error())
	}
	return encoded
}

// DIDKey returns the key as a did:key identifier.
func (k *PublicKey) DIDKey() string {
	return "did:key:" + k.Multibase()
}

// Verify checks a signature with an empty context. See VerifyContext.
func (k *PublicKey) Verify(data []byte, sig string) error {
	return k.VerifyContext(data, sig, "")
}

// VerifyContext checks a base64url signature over data.
//
// For ECDSA keys the signature is r || s over the SHA-256 hash of data itself,
// the form of an ES256 or ES256K JWS, and context must be empty. For ML-DSA keys
// it is the pure (not pre-hashed) FIPS 204 signature bound to context, and the
// empty context is the form of an ML-DSA JWS (RFC 9964). Operations, sign-ins and
// repository commits are none of these: VerifyDomain checks them.
func (k *PublicKey) VerifyContext(data []byte, sig string, context string) error {
	if k.mldsa != nil {
		raw, err := decodeSignature(sig, k.mldsa.Parameters().SignatureSize())
		if err != nil {
			return fmt.Errorf("decode signature: %w", err)
		}
		return k.verifyMLDSA(data, raw, context)
	}
	if context != "" {
		return errors.New("context not supported for ECDSA")
	}
	raw, err := decodeSignature(sig, 2*coordSize)
	if err != nil {
		return fmt.Errorf("decode signature: %w", err)
	}
	return k.verifyECDSA(sha256.Sum256(data), raw)
}

// verifyECDSA checks raw, r || s of 32 bytes each, over a SHA-256 hash. It
// accepts either s; the low-S rule is CheckSignature's.
func (k *PublicKey) verifyECDSA(hash [sha256.Size]byte, raw []byte) error {
	switch k.codec {
	case codecP256Pub:
		r := new(big.Int).SetBytes(raw[:coordSize])
		s := new(big.Int).SetBytes(raw[coordSize:])
		if !ecdsa.Verify(k.p256, hash[:], r, s) {
			return ErrBadSignature
		}
		return nil
	case codecSecp256k1:
		var r, s secp256k1.ModNScalar
		if r.SetByteSlice(raw[:coordSize]) || s.SetByteSlice(raw[coordSize:]) {
			// A component at or above the group order is never a valid
			// signature; SetByteSlice reports that as overflow.
			return ErrBadSignature
		}
		if !dcrecdsa.NewSignature(&r, &s).Verify(hash[:], k.k1) {
			return ErrBadSignature
		}
		return nil
	default:
		return fmt.Errorf("unsupported codec: 0x%x", uint64(k.codec))
	}
}

// verifyMLDSA checks raw, a pure FIPS 204 signature over data bound to
// context.
func (k *PublicKey) verifyMLDSA(data, raw []byte, context string) error {
	if err := mldsa.Verify(k.mldsa, data, raw, &mldsa.Options{Context: context}); err != nil {
		return ErrBadSignature
	}
	return nil
}

// Encode encodes a standard library P-256 public key as did:key.
func Encode(pub *ecdsa.PublicKey) (string, error) {
	k, err := FromECDSA(pub)
	if err != nil {
		return "", err
	}
	return k.DIDKey(), nil
}

// Decode decodes a did:key string. P-256, secp256k1, ML-DSA-65 and ML-DSA-87 are supported. Only
// the canonical form is accepted (see DecodeMultibase), so one key has
// exactly one did:key string and callers may compare keys as strings.
func Decode(didKey string) (*PublicKey, error) {
	if len(didKey) > MaxLength {
		return nil, fmt.Errorf("did:key too long: %d bytes, at most %d", len(didKey), MaxLength)
	}
	if len(didKey) < len(didKeyPrefix) || didKey[:len(didKeyPrefix)] != didKeyPrefix {
		return nil, errors.New("invalid did:key format")
	}
	return DecodeMultibase(didKey[len(didKeyPrefix):])
}

// DecodeMultibase decodes a multikey as a DID document's publicKeyMultibase
// carries it: the did:key identifier without its prefix.
//
// It accepts only the canonical form: base58btc (multibase prefix z), a
// minimal multicodec varint, and the key bytes (compressed point, or the raw
// public key for ML-DSA), so that the input is
// exactly what Multibase would produce for the key. Every other multibase
// base, a padded varint, or anything else whose re-encoding differs from the
// input is refused.
func DecodeMultibase(encoded string) (*PublicKey, error) {
	if len(encoded) > MaxLength-len(didKeyPrefix) {
		return nil, fmt.Errorf("multikey too long: %d bytes, at most %d", len(encoded), MaxLength-len(didKeyPrefix))
	}
	if encoded == "" || encoded[0] != byte(multibase.Base58BTC) {
		return nil, errors.New("multikey must be base58btc (multibase prefix z)")
	}
	_, data, err := multibase.Decode(encoded)
	if err != nil {
		return nil, fmt.Errorf("multibase decode: %w", err)
	}

	codec, n := binary.Uvarint(data)
	if n <= 0 {
		return nil, errors.New("invalid multicodec varint")
	}
	if n != len(multicodecVarint(codec)) {
		return nil, errors.New("multicodec varint is not minimal")
	}

	keyBytes := data[n:]

	var pub *PublicKey
	switch multicodec.Code(codec) {
	case codecP256Pub:
		pub, err = unmarshalP256Compressed(keyBytes)
	case codecSecp256k1:
		pub, err = unmarshalSecp256k1Compressed(keyBytes)
	case CodecMLDSA65:
		pub, err = unmarshalMLDSA(mldsa.MLDSA65(), keyBytes)
	case CodecMLDSA87:
		pub, err = unmarshalMLDSA(mldsa.MLDSA87(), keyBytes)
	default:
		return nil, fmt.Errorf("unsupported multicodec: 0x%x", codec)
	}
	if err != nil {
		return nil, err
	}
	if pub.Multibase() != encoded {
		return nil, errors.New("multikey is not in canonical form")
	}
	return pub, nil
}

func multicodecVarint(code uint64) []byte {
	buf := make([]byte, binary.MaxVarintLen64)
	n := binary.PutUvarint(buf, code)
	return buf[:n]
}

func unmarshalP256Compressed(data []byte) (*PublicKey, error) {
	// The standard library only parses uncompressed points, so decompress
	// with crypto/elliptic first and hand it the SEC 1 uncompressed form.
	x, y := elliptic.UnmarshalCompressed(elliptic.P256(), data)
	if x == nil {
		return nil, errors.New("invalid P-256 compressed point")
	}
	uncompressed := make([]byte, 1+2*coordSize)
	uncompressed[0] = 0x04
	x.FillBytes(uncompressed[1 : 1+coordSize])
	y.FillBytes(uncompressed[1+coordSize:])
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), uncompressed)
	if err != nil {
		return nil, fmt.Errorf("parse P-256 point: %w", err)
	}
	return &PublicKey{codec: codecP256Pub, p256: pub}, nil
}

func unmarshalMLDSA(params mldsa.Parameters, data []byte) (*PublicKey, error) {
	pub, err := mldsa.NewPublicKey(params, data)
	if err != nil {
		return nil, fmt.Errorf("parse %s pubkey: %w", params, err)
	}
	return FromMLDSA(pub)
}

func unmarshalSecp256k1Compressed(data []byte) (*PublicKey, error) {
	if len(data) != 1+coordSize {
		return nil, errors.New("invalid secp256k1 compressed key length")
	}
	pub, err := secp256k1.ParsePubKey(data)
	if err != nil {
		return nil, fmt.Errorf("parse secp256k1 pubkey: %w", err)
	}
	return FromSecp256k1(pub), nil
}

// decodeSignature decodes a base64url-encoded signature, checking that it is
// exactly size bytes.
func decodeSignature(sig string, size int) ([]byte, error) {
	sigBytes, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil {
		return nil, fmt.Errorf("base64url decode: %w", err)
	}
	if len(sigBytes) != size {
		return nil, fmt.Errorf("invalid signature length: got %d, want %d", len(sigBytes), size)
	}
	return sigBytes, nil
}
