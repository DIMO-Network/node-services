package main

import (
	"bytes"
	"crypto/mldsa"
	"encoding/json"
	"testing"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/stretchr/testify/require"
)

// seeded is the key of a seed of 32 bytes b.
func seeded(t *testing.T, params mldsa.Parameters, b byte) didkey.Signer {
	t.Helper()
	key, err := mldsa.NewPrivateKey(params, bytes.Repeat([]byte{b}, mldsa.PrivateKeySize))
	require.NoError(t, err)
	s, err := didkey.NewMLDSASigner(key)
	require.NoError(t, err)
	return s
}

// rootPins is REGISTRY_ROOT_KEYS with roots pinned from entry 1 on.
func rootPins(t *testing.T, roots ...didkey.Signer) string {
	t.Helper()
	pins := make([]did.RootPin, 0, len(roots))
	for _, r := range roots {
		pins = append(pins, did.RootPin{Key: r.DIDKey(), FromN: 1})
	}
	raw, err := json.Marshal(pins)
	require.NoError(t, err)
	return string(raw)
}
