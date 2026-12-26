// Package pqcommit makes and checks pqCommits, the hash commitments by which a
// DID with classical rotation keys names the ML-DSA keys that may take it over
// later. A commitment hides its key until the reveal:
//
//	multikey = uvarint(codec) ‖ public key
//	digest   = SHA-256( Tag ‖ multikey ‖ salt )
//	commit   = multibase(base58btc, multihash(sha2-256, digest))
//
// Nothing needs a length prefix: the tag is fixed, the codec fixes the key's
// length and a salt is SaltLen bytes.
package pqcommit

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"iter"

	"github.com/multiformats/go-multibase"
	"github.com/multiformats/go-multihash"

	"github.com/DIMO-Network/node-services/did-directory/internal/b64url"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
)

const (
	// Tag separates a commitment's hash from every other use of SHA-256.
	Tag = "did:dimo/pqcommit/v1"
	// SaltTag separates a derived salt from every other HMAC of the seed.
	SaltTag = "did:dimo/pqsalt/v1"
	// Max is the most commitments a DID holds. Each one is a separate way to
	// take the DID, not a share of a threshold.
	Max = 3
	// Len is the length of a commitment string.
	Len = 47
	// SaltLen is the length of a salt, in bytes before base64url.
	SaltLen = 32
	// SeedLen is the length of an ML-DSA key's seed, in bytes.
	SeedLen = 32
)

// saltIndexes is how many derived salts FindSalt and NextIndex try.
const saltIndexes = 1 << 16

// ErrBadPQCommit means a pqCommits list is not one the registry accepts.
var ErrBadPQCommit = errors.New("malformed pqCommits")

// Commit returns the commitment to didKey, an ML-DSA-65 or ML-DSA-87 did:key,
// under salt, 32 bytes of canonical base64url. A classical key is refused: only
// an ML-DSA key can ever be revealed. No error repeats the salt.
func Commit(didKey, salt string) (string, error) {
	multikey, err := multikeyOf(didKey)
	if err != nil {
		return "", err
	}
	raw, err := b64url.Decode(salt)
	if err != nil {
		return "", fmt.Errorf("decode salt: %w", err)
	}
	if len(raw) != SaltLen {
		return "", fmt.Errorf("salt is %d bytes, not %d", len(raw), SaltLen)
	}
	return commit(multikey, raw), nil
}

// multikeyOf returns the bytes a commitment binds for didKey, which must name
// an ML-DSA key.
func multikeyOf(didKey string) ([]byte, error) {
	k, err := didkey.Decode(didKey)
	if err != nil {
		return nil, fmt.Errorf("decode committed key: %w", err)
	}
	if !k.IsPostQuantum() {
		return nil, fmt.Errorf("cannot commit to a %s key: only ML-DSA-65 and ML-DSA-87 keys can be revealed", k.Algorithm())
	}
	return append(binary.AppendUvarint(nil, uint64(k.Codec())), k.Compressed()...), nil
}

func commit(multikey, salt []byte) string {
	h := sha256.New()
	h.Write([]byte(Tag))
	h.Write(multikey)
	h.Write(salt)
	// Neither encoder fails for a fixed hash code and base.
	mh, err := multihash.Encode(h.Sum(nil), multihash.SHA2_256)
	if err != nil {
		panic("pqcommit: multihash encode: " + err.Error())
	}
	s, err := multibase.Encode(multibase.Base58BTC, mh)
	if err != nil {
		panic("pqcommit: multibase encode: " + err.Error())
	}
	return s
}

// Validate checks a pqCommits list: at most Max entries, each a canonical
// base58btc sha2-256 multihash of Len characters, sorted ascending bytewise and
// distinct. An empty list is valid. Every error wraps ErrBadPQCommit.
func Validate(commits []string) error {
	if len(commits) > Max {
		return fmt.Errorf("%w: %d commitments, at most %d", ErrBadPQCommit, len(commits), Max)
	}
	for i, c := range commits {
		if err := validateOne(c); err != nil {
			return fmt.Errorf("%w: entry %d: %w", ErrBadPQCommit, i, err)
		}
		if i > 0 && commits[i-1] >= c {
			return fmt.Errorf("%w: entries must be sorted and distinct", ErrBadPQCommit)
		}
	}
	return nil
}

func validateOne(c string) error {
	// Checked first: base58 decoding is quadratic in the input length.
	if len(c) != Len {
		return fmt.Errorf("%d characters, not %d", len(c), Len)
	}
	if c[0] != byte(multibase.Base58BTC) {
		return errors.New("not base58btc (multibase prefix z)")
	}
	_, mh, err := multibase.Decode(c)
	if err != nil {
		return fmt.Errorf("multibase decode: %w", err)
	}
	if len(mh) != 2+sha256.Size || mh[0] != multihash.SHA2_256 || mh[1] != sha256.Size {
		return errors.New("not a sha2-256 multihash")
	}
	again, err := multibase.Encode(multibase.Base58BTC, mh)
	if err != nil || again != c {
		return errors.New("not in canonical form")
	}
	return nil
}

// Opens reports whether didKey and salt open one of commits. Each entry is
// compared in constant time, and all of them are compared.
func Opens(commits []string, didKey, salt string) bool {
	want, err := Commit(didKey, salt)
	if err != nil {
		return false
	}
	found := 0
	for _, c := range commits {
		found |= subtle.ConstantTimeCompare([]byte(c), []byte(want))
	}
	return found == 1
}

// NewSalt returns SaltLen random bytes as base64url, for a key with no seed to
// derive from. The caller must keep it: without it the commitment can't be
// opened.
func NewSalt() (string, error) {
	raw := make([]byte, SaltLen)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("read random salt: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// DeriveSalt returns salt i of a seed-held key:
// HMAC-SHA256(key = seed, SaltTag ‖ u32be(i)), as base64url. The seed alone
// reopens every commitment made with these salts. Each new commitment takes the
// next unused i.
//
// The seed must be the key's own, SeedLen bytes that nobody else has. Whoever has it can
// derive the salts too, so one of another length, which may be missing or cut short, is
// refused.
func DeriveSalt(seed []byte, i uint32) (string, error) {
	if len(seed) != SeedLen {
		return "", fmt.Errorf("the seed is %d bytes, not %d", len(seed), SeedLen)
	}
	return base64.RawURLEncoding.EncodeToString(deriveSalt(seed, i)), nil
}

func deriveSalt(seed []byte, i uint32) []byte {
	mac := hmac.New(sha256.New, seed)
	mac.Write(binary.BigEndian.AppendUint32([]byte(SaltTag), i))
	return mac.Sum(nil)
}

// FindSalt returns the first i from 0 to 65535 whose derived salt, with didKey,
// opens one of commits, and that salt. ok is false when none does, or the seed is none.
func FindSalt(seed []byte, didKey string, commits []string) (i uint32, salt string, ok bool) {
	for i, salt := range derived(seed, didKey, commits) {
		return i, salt, true
	}
	return 0, "", false
}

// NextIndex returns the index for the seed's next commitment: the one after the last
// from 0 to 65535 whose derived salt, with didKey, opens one of commits. Those must be
// all that the DID has ever had, for a salt that is used twice makes the same
// commitment again. ok is false when FindSalt would not find the next one.
func NextIndex(seed []byte, didKey string, commits []string) (i uint32, ok bool) {
	if _, err := multikeyOf(didKey); err != nil || len(seed) != SeedLen {
		return 0, false
	}
	for used := range derived(seed, didKey, commits) {
		i = used + 1
	}
	return i, i < saltIndexes
}

// derived ranges over the indexes from 0 to 65535, in order, whose derived salts open
// one of commits with didKey, and over those salts.
func derived(seed []byte, didKey string, commits []string) iter.Seq2[uint32, string] {
	return func(yield func(uint32, string) bool) {
		// Decoded once: expanding an ML-DSA key 65,536 times would take seconds.
		multikey, err := multikeyOf(didKey)
		if err != nil || len(commits) == 0 || len(seed) != SeedLen {
			return
		}
		want := make(map[string]bool, len(commits))
		for _, c := range commits {
			want[c] = true
		}
		for i := range uint32(saltIndexes) {
			salt := deriveSalt(seed, i)
			if want[commit(multikey, salt)] && !yield(i, base64.RawURLEncoding.EncodeToString(salt)) {
				return
			}
		}
	}
}
