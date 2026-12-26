package app

import (
	"bytes"
	"compress/gzip"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/DIMO-Network/node-services/vt/internal/config"
	"github.com/DIMO-Network/node-services/vt/internal/safetransport"
	"github.com/gofiber/fiber/v2"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func sendEncoded(t *testing.T, app *fiber.App, method, path string, body []byte, encodings ...string) int {
	t.Helper()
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

func gzipped(t *testing.T, body []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	w := gzip.NewWriter(&out)
	_, err := w.Write(body)
	require.NoError(t, err)
	require.NoError(t, w.Close())
	return out.Bytes()
}

// serverBodyLimit bounds what a handler reads, so a body may not pass it by
// being compressed.
func TestNewFiberApp_RefusesEncodedBodies(t *testing.T) {
	app := newFiberApp()
	longest := 0
	app.Post("/read", func(c *fiber.Ctx) error {
		longest = max(longest, len(c.Body()))
		return c.SendStatus(http.StatusOK)
	})
	zipped := gzipped(t, append(bytes.Repeat([]byte(" "), serverBodyLimit), "{}"...))
	require.Less(t, len(zipped), serverBodyLimit)

	for _, encodings := range [][]string{{"gzip"}, {"br"}, {"deflate"}, {"GZIP"}, {"identity, gzip"}, {"identity", "gzip"}, {"gzip", "identity"}} {
		assert.Equal(t, http.StatusUnsupportedMediaType, sendEncoded(t, app, http.MethodPost, "/read", zipped, encodings...), encodings)
	}
	assert.Zero(t, longest, "no handler read a body")

	for _, encodings := range [][]string{nil, {"identity"}} {
		assert.Equal(t, http.StatusOK, sendEncoded(t, app, http.MethodPost, "/read", []byte("{}"), encodings...), encodings)
	}
	assert.Equal(t, 2, longest)
}

// Every route of the real app refuses one, before sign-in is checked.
func TestCreateFiberApp_RefusesEncodedBodies(t *testing.T) {
	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"keys":[]}`))
	}))
	t.Cleanup(jwks.Close)
	app, err := CreateFiberApp(zerolog.Nop(), nil, nil, nil, nil, safetransport.Strict(), &config.Settings{IdentityJWKSURL: jwks.URL}, nil)
	require.NoError(t, err)

	body := gzipped(t, []byte("{}"))
	tried := 0
	for _, r := range app.GetRoutes(true) {
		if r.Method == http.MethodHead {
			continue
		}
		tried++
		path := strings.NewReplacer(":webhookId", "w", ":assetDID", "did:dimo:car", "*", "index.html").Replace(r.Path)
		assert.Equal(t, http.StatusUnsupportedMediaType, sendEncoded(t, app, r.Method, path, body, "gzip"), "%s %s", r.Method, r.Path)
	}
	assert.Greater(t, tried, 12)
	assert.Equal(t, http.StatusOK, sendEncoded(t, app, http.MethodGet, "/", nil))
}
