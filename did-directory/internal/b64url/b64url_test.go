package b64url

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDecodeCanonical(t *testing.T) {
	for in, want := range map[string][]byte{
		"":     {},
		"AA":   {0x00},
		"_-8":  {0xff, 0xef},
		"AAAA": {0x00, 0x00, 0x00},
	} {
		got, err := Decode(in)
		require.NoError(t, err, "%q", in)
		assert.Equal(t, want, got, "%q", in)
	}

	// Go's RawURLEncoding accepts the first, the third and the fourth: it
	// drops trailing bits and skips line breaks.
	for name, in := range map[string]string{
		"non-zero trailing bits": "AB",
		"padding":                "AA==",
		"LF":                     "A\nA",
		"CRLF":                   "A\r\nA",
		"standard alphabet":      "A+",
		"one character":          "A",
	} {
		got, err := Decode(in)
		assert.ErrorIs(t, err, ErrNonCanonical, name)
		assert.Nil(t, got, name)
	}
}

// The sentinel also covers a high-s ECDSA signature and a commitment of the
// wrong length, so its text does not name base64url.
func TestErrNonCanonicalText(t *testing.T) {
	assert.EqualError(t, ErrNonCanonical, "not canonical")
}
