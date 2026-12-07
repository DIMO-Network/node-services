package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestQueryWithGivenToken: --token sends the saved token to dq with a fresh
// DPoP proof from the caller's key, and never goes near dauth.
func TestQueryWithGivenToken(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	const caller = "did:dimo:insurer"
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	require.NoError(t, SaveKey(caller, key))

	var dauthCalls atomic.Int32
	dauth := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dauthCalls.Add(1)
		http.Error(w, "dauth must not be called", http.StatusInternalServerError)
	}))
	t.Cleanup(dauth.Close)

	var authorization, proof string
	dq := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authorization, proof = r.Header.Get("Authorization"), r.Header.Get("DPoP")
		_, _ = w.Write([]byte(`{"data":{}}`))
	}))
	t.Cleanup(dq.Close)

	// runQuery prints dq's answer to stdout; keep it out of the test output.
	stdout := os.Stdout
	devNull, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	require.NoError(t, err)
	os.Stdout = devNull
	t.Cleanup(func() { os.Stdout = stdout; _ = devNull.Close() })

	runQuery([]string{
		"--dauth", dauth.URL, "--dq", dq.URL, "--did", caller, "--vehicle", "did:dimo:car1",
		"--abilities", "telemetry:read", "--token", "tok123", "--query", "{ __typename }",
	})

	assert.Equal(t, "DPoP tok123", authorization)
	assert.NotEmpty(t, proof)
	assert.Zero(t, dauthCalls.Load(), "dauth was called")
}
