package orghost

import (
	"bytes"
	"compress/gzip"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/DIMO-Network/node-services/did-directory/internal/orghost/store"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// maxBodyBytes bounds what a handler reads, so a body may not pass it by being
// compressed, whichever route it is sent to and whoever sends it.
func TestServer_RefusesEncodedBodies(t *testing.T) {
	h := newHost(t, store.NewMemoryStore())
	party := []byte(`{"kind":"org"}`)
	var zipped bytes.Buffer
	w := gzip.NewWriter(&zipped)
	_, err := w.Write(append(bytes.Repeat([]byte(" "), maxBodyBytes), party...))
	require.NoError(t, err)
	require.NoError(t, w.Close())
	require.Less(t, zipped.Len(), maxBodyBytes)

	send := func(method, path, as string, body []byte, encodings ...string) int {
		req := httptest.NewRequest(method, path, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		for _, e := range encodings {
			req.Header.Add("Content-Encoding", e)
		}
		if as != "" {
			require.NoError(t, h.issuer.present(req, h.issuer.identity(t, as)))
		}
		resp, err := h.app.Test(req, -1)
		require.NoError(t, err)
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	const path = "/parties/did:dimo:x"
	assert.Equal(t, http.StatusUnsupportedMediaType, send(http.MethodPut, path, dimoDID, zipped.Bytes(), "gzip"))
	assert.Equal(t, http.StatusUnsupportedMediaType, send(http.MethodPut, path, dimoDID, zipped.Bytes(), "identity", "gzip"))
	assert.Equal(t, http.StatusOK, send(http.MethodPut, path, dimoDID, party, "identity"))
	assert.Equal(t, http.StatusOK, send(http.MethodPut, path, dimoDID, party))

	// Every route the app has but the probes, so one added later is covered.
	tried := 0
	for _, r := range h.app.GetRoutes(true) {
		if r.Method == http.MethodHead || r.Path == "/ping" || r.Path == "/health" {
			continue
		}
		tried++
		path := strings.NewReplacer(":org", "did:dimo:org", ":collection", "c", ":rkey", "k", ":did", "did:dimo:x", ":id", "i", ":vehicle", "did:dimo:v").Replace(r.Path)
		assert.Equal(t, http.StatusUnsupportedMediaType, send(r.Method, path, "", zipped.Bytes(), "gzip"), "%s %s", r.Method, r.Path)
	}
	assert.Greater(t, tried, 20)
}
