package did

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"

	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	dcrecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

// Fixed private keys for the golden vectors. They are test material only.
const (
	vectorWalletKeyHex = "1111111111111111111111111111111111111111111111111111111111111111" // secp256k1
	vectorPhoneKeyHex  = "2222222222222222222222222222222222222222222222222222222222222222" // P-256
	vectorCLIKeyHex    = "3333333333333333333333333333333333333333333333333333333333333333" // secp256k1
	vectorOrgRootHex   = "4444444444444444444444444444444444444444444444444444444444444444" // secp256k1, org root
	vectorOrgKeyHex    = "5555555555555555555555555555555555555555555555555555555555555555" // P-256, #dimo_org
	vectorCustodyHex   = "6666666666666666666666666666666666666666666666666666666666666666" // secp256k1, car custody key
	vectorBuyerHex     = "7777777777777777777777777777777777777777777777777777777777777777" // secp256k1, the buyer's car custody key
	vectorRotatedHex   = "8888888888888888888888888888888888888888888888888888888888888888" // secp256k1, the custody key after revoke_since
	vectorResaleHex    = "9999999999999999999999999999999999999999999999999999999999999999" // secp256k1, the second buyer's car custody key
	vectorMovedHex     = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" // secp256k1, the car custody key a move hands custody to
)

// pqVectorKeys are the keys of the post-quantum vectors, by the names the files
// use. PQ-A and PQ-C have the same seed and other parameter sets, so they are
// two keys. The registry signs its receipts with PQ-R, and with PQ-R2 after a
// rotation. ROOT and ROOT2 sign its entries.
var pqVectorKeys = []struct{ name, alg, private string }{
	{"wallet", didkey.AlgES256K, vectorWalletKeyHex},
	{"phone", didkey.AlgES256, vectorPhoneKeyHex},
	{"custody", didkey.AlgES256K, vectorCustodyHex},
	{"buyer", didkey.AlgES256K, vectorBuyerHex},
	{"rotated", didkey.AlgES256K, vectorRotatedHex},
	{"PQ-A", didkey.AlgMLDSA65, hex.EncodeToString(countUp(0x00))},
	{"PQ-B", didkey.AlgMLDSA65, hex.EncodeToString(countUp(0x20))},
	{"PQ-C", didkey.AlgMLDSA87, hex.EncodeToString(countUp(0x00))},
	{"PQ-D", didkey.AlgMLDSA65, hex.EncodeToString(countUp(0x40))},
	{"PQ-R", didkey.AlgMLDSA65, hex.EncodeToString(countUp(0x60))},
	{"PQ-R2", didkey.AlgMLDSA65, hex.EncodeToString(countUp(0xe0))},
	{"ROOT", didkey.AlgMLDSA87, hex.EncodeToString(countUp(0x60))},
	{"ROOT2", didkey.AlgMLDSA87, hex.EncodeToString(countUp(0xa0))},
}

// countUp returns the 32 bytes first, first+1 and so on: a seed or a salt.
func countUp(first byte) []byte {
	out := make([]byte, 32)
	for i := range out {
		out[i] = first + byte(i)
	}
	return out
}

// VectorKey is a fixed private key as a vector file shows it.
type VectorKey struct {
	Alg string `json:"alg"`
	// Private is a classical key's scalar, or the seed that FIPS 204's
	// ML-DSA.KeyGen expands into a post-quantum one, in hex.
	Private string `json:"private"`
	DIDKey  string `json:"didKey"`
}

// vectorSigner signs with a fixed key. It is a didkey.Signer whose signature
// over a message is always the same, so that a generated file is, where those of
// package didkey put fresh randomness into every P-256 and ML-DSA signature.
type vectorSigner struct {
	pub *didkey.PublicKey
	// sign returns the raw signature over msg under domain. Without a domain it
	// signs as a JWS does, ECDSA over the hash of msg alone and ML-DSA with an
	// empty context, which no operation may be signed by.
	sign func(domain string, msg []byte) ([]byte, error)
}

func (s *vectorSigner) DIDKey() string    { return s.pub.DIDKey() }
func (s *vectorSigner) Algorithm() string { return s.pub.Algorithm() }

// SignDomain implements didkey.Signer.
func (s *vectorSigner) SignDomain(_ context.Context, domain string, msg []byte) (string, error) {
	if err := didkey.CheckDomain(domain); err != nil {
		return "", err
	}
	raw, err := s.sign(domain, msg)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// newVectorSigner returns the signer of a private key in the form of
// VectorKey.Private.
func newVectorSigner(alg, private string) (*vectorSigner, error) {
	raw, err := hex.DecodeString(private)
	if err != nil {
		return nil, err
	}
	switch alg {
	case didkey.AlgES256K:
		key := secp256k1.PrivKeyFromBytes(raw)
		return &vectorSigner{didkey.FromSecp256k1(key.PubKey()), func(domain string, msg []byte) ([]byte, error) {
			// The library signs per RFC 6979 and returns the low s.
			sig := dcrecdsa.Sign(key, ecdsaDigest(domain, msg))
			r, s := sig.R(), sig.S()
			rb, sb := r.Bytes(), s.Bytes()
			return append(rb[:], sb[:]...), nil
		}}, nil
	case didkey.AlgES256:
		key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), raw)
		if err != nil {
			return nil, err
		}
		pub, err := didkey.FromECDSA(&key.PublicKey)
		if err != nil {
			return nil, err
		}
		return &vectorSigner{pub, func(domain string, msg []byte) ([]byte, error) {
			rs, err := signP256(key, ecdsaDigest(domain, msg))
			if err != nil {
				return nil, err
			}
			return didkey.NormalizeLowS(didkey.AlgES256, rs)
		}}, nil
	case didkey.AlgMLDSA65, didkey.AlgMLDSA87:
		params := mldsa.MLDSA65()
		if alg == didkey.AlgMLDSA87 {
			params = mldsa.MLDSA87()
		}
		key, err := mldsa.NewPrivateKey(params, raw)
		if err != nil {
			return nil, err
		}
		pub, err := didkey.FromMLDSA(key.PublicKey())
		if err != nil {
			return nil, err
		}
		return &vectorSigner{pub, func(domain string, msg []byte) ([]byte, error) {
			return key.SignDeterministic(msg, &mldsa.Options{Context: domain})
		}}, nil
	default:
		return nil, fmt.Errorf("no vector key has the alg %q", alg)
	}
}

// ecdsaDigest is the hash an ECDSA key signs for msg under domain.
func ecdsaDigest(domain string, msg []byte) []byte {
	if domain != "" {
		msg = didkey.Frame(domain, msg)
	}
	hash := sha256.Sum256(msg)
	return hash[:]
}

// signP256 signs digest, a SHA-256, per RFC 6979 and returns r ‖ s as it comes.
// For about every second digest that s is above half the group order.
func signP256(key *ecdsa.PrivateKey, digest []byte) ([]byte, error) {
	// Without a source of randomness the signature is the RFC's deterministic one.
	der, err := key.Sign(nil, digest, crypto.SHA256)
	if err != nil {
		return nil, err
	}
	var sig struct{ R, S *big.Int }
	if rest, err := asn1.Unmarshal(der, &sig); err != nil || len(rest) != 0 {
		return nil, errors.Join(errors.New("not an ASN.1 signature"), err)
	}
	rs := make([]byte, 64)
	sig.R.FillBytes(rs[:32])
	sig.S.FillBytes(rs[32:])
	return rs, nil
}
