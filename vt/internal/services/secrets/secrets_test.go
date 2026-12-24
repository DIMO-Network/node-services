package secrets

import (
	"crypto/rand"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPlaintextRoundtrip(t *testing.T) {
	t.Parallel()
	c := Plaintext{}
	ct, err := c.Encrypt("hello")
	require.NoError(t, err)
	require.Equal(t, "hello", ct)
	pt, err := c.Decrypt(ct)
	require.NoError(t, err)
	require.Equal(t, "hello", pt)
}

func TestAESGCMRequiresCorrectKeySize(t *testing.T) {
	t.Parallel()
	_, err := NewAESGCM(make([]byte, 16))
	require.Error(t, err)
}

func TestAESGCMRoundtrip(t *testing.T) {
	t.Parallel()
	key := make([]byte, 32)
	_, err := rand.Read(key)
	require.NoError(t, err)
	c, err := NewAESGCM(key)
	require.NoError(t, err)

	secret := "the rain in spain"
	ct, err := c.Encrypt(secret)
	require.NoError(t, err)
	require.NotEqual(t, secret, ct, "ciphertext must differ from plaintext")

	pt, err := c.Decrypt(ct)
	require.NoError(t, err)
	require.Equal(t, secret, pt)
}

// A secret that was stored before the key was set is hex too, as is an encrypted one.
func TestAESGCMDecryptStoredPlaintext(t *testing.T) {
	t.Parallel()
	c, err := NewAESGCM(make([]byte, 32))
	require.NoError(t, err)
	for _, stored := range []string{strings.Repeat("ab", 32), "plain-old-secret", ""} {
		pt, err := c.Decrypt(stored)
		require.NoError(t, err)
		require.Equal(t, stored, pt)
	}
}

func TestPlaintextRefusesAnEncryptedSecret(t *testing.T) {
	t.Parallel()
	c, err := NewAESGCM(make([]byte, 32))
	require.NoError(t, err)
	ct, err := c.Encrypt(strings.Repeat("ab", 32))
	require.NoError(t, err)
	_, err = Plaintext{}.Decrypt(ct)
	require.ErrorContains(t, err, "SIGNING_SECRET_KEY_HEX is not set")
	pt, err := Plaintext{}.Decrypt(strings.Repeat("ab", 32))
	require.NoError(t, err)
	require.Equal(t, strings.Repeat("ab", 32), pt)
}

func TestAESGCMDecryptWrongKey(t *testing.T) {
	t.Parallel()
	k1 := make([]byte, 32)
	k2 := make([]byte, 32)
	_, _ = rand.Read(k1)
	_, _ = rand.Read(k2)
	c1, _ := NewAESGCM(k1)
	c2, _ := NewAESGCM(k2)

	ct, err := c1.Encrypt("secret")
	require.NoError(t, err)
	_, err = c2.Decrypt(ct)
	require.ErrorContains(t, err, "auth tag mismatch")
}
