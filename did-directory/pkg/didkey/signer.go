package didkey

import (
	"context"
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	dcrecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

// Signer signs with one key, held in the process or behind a remote service.
type Signer interface {
	// DIDKey returns the key's did:key identifier.
	DIDKey() string
	// Algorithm returns the key's algorithm, one of the Alg constants.
	Algorithm() string
	// SignDomain signs msg under domain, one of the Domain constants, and
	// returns the signature as the key's VerifyDomain accepts it: canonical
	// base64url, and low-S for ECDSA. An empty domain is an error, because it
	// would be the JWS form.
	SignDomain(ctx context.Context, domain string, msg []byte) (string, error)
}

// localSigner is a Signer for a private key held in the process. sign returns
// the raw signature over msg under a domain that CheckDomain has accepted.
type localSigner struct {
	didKey string
	alg    string
	sign   func(domain string, msg []byte) ([]byte, error)
}

func newLocalSigner(pub *PublicKey, sign func(domain string, msg []byte) ([]byte, error)) Signer {
	return &localSigner{didKey: pub.DIDKey(), alg: pub.Algorithm(), sign: sign}
}

func (s *localSigner) DIDKey() string    { return s.didKey }
func (s *localSigner) Algorithm() string { return s.alg }

func (s *localSigner) SignDomain(_ context.Context, domain string, msg []byte) (string, error) {
	if err := CheckDomain(domain); err != nil {
		return "", err
	}
	raw, err := s.sign(domain, msg)
	if err != nil {
		return "", fmt.Errorf("%s sign: %w", s.alg, err)
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// NewECDSASigner returns a Signer for a P-256 key. Other curves are refused,
// and so is a key that is not whole: a missing or off-curve public point, or a
// private scalar that is out of range or belongs to another public key.
func NewECDSASigner(key *ecdsa.PrivateKey) (Signer, error) {
	if key == nil || key.Curve == nil {
		return nil, errors.New("no ECDSA private key")
	}
	pub, err := FromECDSA(&key.PublicKey)
	if err != nil {
		return nil, err
	}
	if err := checkECDSAKey(key); err != nil {
		return nil, fmt.Errorf("invalid P-256 private key: %w", err)
	}
	return newLocalSigner(pub, func(domain string, msg []byte) ([]byte, error) {
		hash := sha256.Sum256(Frame(domain, msg))
		r, s, err := ecdsa.Sign(rand.Reader, key, hash[:])
		if err != nil {
			return nil, err
		}
		rs := make([]byte, 2*coordSize)
		r.FillBytes(rs[:coordSize])
		s.FillBytes(rs[coordSize:])
		return NormalizeLowS(AlgES256, rs)
	}), nil
}

// checkECDSAKey reports whether key's public point is on its curve and is the
// one its private scalar derives. A signer built from any other key would name
// a did:key that none of its signatures verify under.
func checkECDSAKey(key *ecdsa.PrivateKey) error {
	// Every encoder in the standard library panics on a nil one of these, and
	// nothing else tells whether they are set.
	if key.X == nil || key.Y == nil || key.D == nil { //nolint:staticcheck // SA1019: only the deprecated fields show a missing point or scalar
		return errors.New("missing public point or private scalar")
	}
	if _, err := key.PublicKey.Bytes(); err != nil {
		return err
	}
	d, err := key.Bytes()
	if err != nil {
		return err
	}
	derived, err := ecdsa.ParseRawPrivateKey(key.Curve, d)
	if err != nil {
		return err
	}
	if !derived.PublicKey.Equal(&key.PublicKey) {
		return errors.New("public key does not match the private scalar")
	}
	return nil
}

// NewSecp256k1Signer returns a Signer for a secp256k1 key.
func NewSecp256k1Signer(key *secp256k1.PrivateKey) Signer {
	return newLocalSigner(FromSecp256k1(key.PubKey()), func(domain string, msg []byte) ([]byte, error) {
		hash := sha256.Sum256(Frame(domain, msg))
		// The library signs per RFC 6979 and always returns the low s.
		sig := dcrecdsa.Sign(key, hash[:])
		r, s := sig.R(), sig.S()
		rs := make([]byte, 2*coordSize)
		r.PutBytesUnchecked(rs[:coordSize])
		s.PutBytesUnchecked(rs[coordSize:])
		return rs, nil
	})
}

// NewMLDSASigner returns a Signer for an ML-DSA-65 or ML-DSA-87 key. ML-DSA-44
// is refused. Signing is hedged, FIPS 204's default: fresh randomness goes into
// every signature, so two signatures over the same message differ.
func NewMLDSASigner(key *mldsa.PrivateKey) (Signer, error) {
	// PublicKey of a zero key has no parameter set, and asking for it panics.
	if key == nil || *key == (mldsa.PrivateKey{}) {
		return nil, errors.New("no ML-DSA private key")
	}
	pub, err := FromMLDSA(key.PublicKey())
	if err != nil {
		return nil, err
	}
	return newLocalSigner(pub, func(domain string, msg []byte) ([]byte, error) {
		// The library takes the unframed message and builds the framing.
		return key.Sign(nil, msg, &mldsa.Options{Context: domain})
	}), nil
}
