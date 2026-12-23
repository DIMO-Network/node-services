package server

import (
	"bytes"
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/DIMO-Network/node-services/did-directory/internal/config"
	dimocrypto "github.com/DIMO-Network/node-services/did-directory/internal/crypto"
	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/store"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// maxBodyBytes bounds what a handler reads, so a body may not pass it by being
// compressed: a genesis that would be accepted as sent is refused before the
// handler when its Content-Encoding says it is encoded.
func TestSubmit_RefusesEncodedBodies(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	dk, err := dimocrypto.EncodeDIDKey(&key.PublicKey)
	require.NoError(t, err)
	op := &did.Operation{Type: did.OpTypeCreate, RotationKeys: []string{dk}, VerificationMethods: map[string]string{"signing": dk},
		AlsoKnownAs: []string{}, Services: map[string]did.Service{}}
	data, err := json.Marshal(op.ToUnsigned())
	require.NoError(t, err)
	op.Sig, err = dimocrypto.SignOperation(key, data)
	require.NoError(t, err)
	id, err := did.DeriveFromGenesis(op)
	require.NoError(t, err)
	raw, err := json.Marshal(op)
	require.NoError(t, err)

	var zipped bytes.Buffer
	w := gzip.NewWriter(&zipped)
	_, err = w.Write(append(bytes.Repeat([]byte(" "), 2*maxBodyBytes), raw...))
	require.NoError(t, err)
	require.NoError(t, w.Close())
	require.Less(t, zipped.Len(), maxBodyBytes)

	st := &countingStore{Store: store.NewMemoryStore()}
	app := New(&config.Settings{ExportPageSize: 100}, st, zerolog.Nop())
	send := func(method, path string, body []byte, encodings ...string) int {
		req := httptest.NewRequest(method, path, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		for _, e := range encodings {
			req.Header.Add("Content-Encoding", e)
		}
		resp, err := app.Test(req, -1)
		require.NoError(t, err)
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	for _, encodings := range [][]string{{"gzip"}, {"br"}, {"deflate"}, {"GZIP"}, {"identity, gzip"}, {"identity", "gzip"}, {"gzip", "identity"}} {
		assert.Equal(t, http.StatusUnsupportedMediaType, send(http.MethodPost, "/"+id, zipped.Bytes(), encodings...), encodings)
	}
	// Every route the app has but the probes, so one added later is covered.
	tried := 0
	for _, r := range app.GetRoutes(true) {
		if r.Method == http.MethodHead || r.Path == "/ping" || r.Path == "/health" {
			continue
		}
		tried++
		path := strings.ReplaceAll(r.Path, ":did", id)
		assert.Equal(t, http.StatusUnsupportedMediaType, send(r.Method, path, zipped.Bytes(), "gzip"), "%s %s", r.Method, r.Path)
	}
	assert.GreaterOrEqual(t, tried, 6)
	assert.Zero(t, st.calls.Load(), "no handler ran")

	assert.Equal(t, http.StatusOK, send(http.MethodPost, "/"+id, raw, "identity"))
	assert.Equal(t, http.StatusOK, send(http.MethodGet, "/"+id, nil))
}
