package control

import (
	"encoding/base64"
	"fmt"
	"strings"
)

// VectorCase is one golden commitment: an opening and what Commit makes of it.
type VectorCase struct {
	Name       string  `json:"name"`
	Opening    Opening `json:"opening"`
	Commitment string  `json:"commitment"`
}

// VectorFile is the content of testdata/vectors/control.json. The transactions
// SDK syncs it and checks its own commitments against it.
type VectorFile struct {
	Version int          `json:"version"`
	Cases   []VectorCase `json:"cases"`
}

const (
	// vectorPersonDID is the DID of the did-ops.json case genesis-wallet-only,
	// the controller of the car in car-genesis-k1-custody.
	vectorPersonDID = "did:dimo:bzpy22ybsc6kc2rnb2ts5sg5"

	// vectorMaxControllerLen is the longest controller the vectors carry, the
	// pre-ML-DSA did:key limit (the value stays so the vectors stay
	// byte-stable). Commit length-prefixes the controller, so the
	// SDK must not assume a short DID.
	vectorMaxControllerLen = 128
)

// vectorSalt returns the 32 bytes seed, seed+1, ... encoded as an Opening salt.
// Seed 0 is the car genesis salt in did-ops.json.
func vectorSalt(seed byte) string {
	b := make([]byte, SaltLen)
	for i := range b {
		b[i] = seed + byte(i)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// GenerateVectors builds the golden commitment vectors. Everything is fixed, so
// regeneration is byte-stable.
func GenerateVectors() (VectorFile, error) {
	maxController := "did:dimo:" + strings.Repeat("a", vectorMaxControllerLen-len("did:dimo:"))
	openings := []struct {
		name    string
		opening Opening
	}{
		{"era-0", Opening{Controller: vectorPersonDID, Era: 0, Salt: vectorSalt(0)}},
		{"era-1", Opening{Controller: vectorPersonDID, Era: 1, Salt: vectorSalt(0)}},
		{"era-2-pow-40", Opening{Controller: vectorPersonDID, Era: 1 << 40, Salt: vectorSalt(0)}},
		{"era-max-u64", Opening{Controller: vectorPersonDID, Era: ^uint64(0), Salt: vectorSalt(0)}},
		{"other-salt", Opening{Controller: vectorPersonDID, Era: 0, Salt: vectorSalt(0x80)}},
		{"controller-max-length", Opening{Controller: maxController, Era: 0, Salt: vectorSalt(0)}},
	}
	f := VectorFile{Version: 1}
	for _, o := range openings {
		c, err := Commit(o.opening)
		if err != nil {
			return VectorFile{}, fmt.Errorf("%s: %w", o.name, err)
		}
		f.Cases = append(f.Cases, VectorCase{Name: o.name, Opening: o.opening, Commitment: c})
	}
	return f, nil
}
