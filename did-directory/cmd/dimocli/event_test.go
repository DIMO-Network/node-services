package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// din stores milliseconds, so a finer time would leave an event whose signature
// nobody can verify later.
func TestSignedEvent_CutsTheTime(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	require.NoError(t, SaveKey("did:dimo:relay", key))
	out, err := signedEvent("did:dimo:relay", "did:dimo:car", "serial:1", "", "dimo.status", "default/v1.0", `{}`,
		time.Date(2026, 12, 1, 11, 0, 0, 5_999_999, time.FixedZone("", 3600)))
	require.NoError(t, err)
	var ev struct{ Time string }
	require.NoError(t, json.Unmarshal([]byte(out), &ev))
	assert.Equal(t, "2026-12-01T10:00:00.005Z", ev.Time)
}
