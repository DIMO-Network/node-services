package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
)

// A key openssl made, private or public, gives its did:key and nothing else.
func TestPEMPubkey(t *testing.T) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	want, err := didkey.Encode(&k.PublicKey)
	require.NoError(t, err)
	must := func(b []byte, err error) []byte { t.Helper(); require.NoError(t, err); return b }
	file := func(content []byte) string {
		p := filepath.Join(t.TempDir(), "relay.pem")
		require.NoError(t, os.WriteFile(p, content, 0o600))
		return p
	}
	block := func(kind string, b []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: b}) }
	sec1, pkcs8 := must(x509.MarshalECPrivateKey(k)), must(x509.MarshalPKCS8PrivateKey(k))
	for name, content := range map[string][]byte{
		"openssl ecparam":         block("EC PRIVATE KEY", sec1),
		"with its curve's name":   append(block("EC PARAMETERS", []byte{6, 8, 42, 134, 72, 206, 61, 3, 1, 7}), block("EC PRIVATE KEY", sec1)...),
		"openssl genpkey":         block("PRIVATE KEY", pkcs8),
		"openssl pkey -pubout":    block("PUBLIC KEY", must(x509.MarshalPKIXPublicKey(&k.PublicKey))),
		"something else in front": append([]byte("the relay's key\n"), block("PRIVATE KEY", pkcs8)...),
	} {
		got, err := pemPubkey(file(content))
		require.NoError(t, err, name)
		assert.Equal(t, want, got, name)
	}
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	other, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	for name, content := range map[string][]byte{
		"nothing":       nil,
		"no PEM":        []byte("hunter2"),
		"broken":        block("PRIVATE KEY", []byte("hunter2")),
		"another curve": block("PRIVATE KEY", must(x509.MarshalPKCS8PrivateKey(other))),
		"another kind":  block("PRIVATE KEY", must(x509.MarshalPKCS8PrivateKey(ed))),
	} {
		got, err := pemPubkey(file(content))
		require.Error(t, err, name)
		assert.Empty(t, got, name)
		assert.NotContains(t, err.Error(), "hunter2", name)
	}
}
