// Package b64url decodes base64url fields that must have exactly one
// encoding.
package b64url

import (
	"encoding/base64"
	"errors"
	"fmt"
)

// ErrNonCanonical means a string is not the one base64url encoding, without
// padding, of the bytes it stands for.
var ErrNonCanonical = errors.New("not canonical base64url")

// Decode decodes unpadded base64url and accepts only the string that encoding
// the result gives back. Go's decoder alone also takes non-zero trailing bits
// and skips CR and LF, so one value would have many spellings, and an
// operation could be stored under several hashes. Every error wraps
// ErrNonCanonical. None repeats the input, which can be a private salt.
func Decode(s string) ([]byte, error) {
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNonCanonical, err)
	}
	if base64.RawURLEncoding.EncodeToString(raw) != s {
		return nil, fmt.Errorf("%w: trailing bits or a line break", ErrNonCanonical)
	}
	return raw, nil
}
