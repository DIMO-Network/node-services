package server

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/DIMO-Network/node-services/did-directory/internal/config"
	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/store/storetest"
	"github.com/gofiber/fiber/v2"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testDID = "did:dimo:abc"

func limitedApp(t *testing.T, read, write config.RateLimit, trusted ...string) *fiber.App {
	cfg := &config.Settings{RegistryNetwork: did.NetworkProd, ExportPageSize: 100, ReadLimit: read, WriteLimit: write}
	for _, p := range trusted {
		cfg.TrustedProxyPrefixes = append(cfg.TrustedProxyPrefixes, netip.MustParsePrefix(p))
	}
	return New(cfg, storetest.Memory(t), zerolog.Nop())
}

func do(t *testing.T, app *fiber.App, method, path, xff string) *http.Response {
	t.Helper()
	var req *http.Request
	if method == http.MethodPost {
		req = httptest.NewRequest(method, path, strings.NewReader("{}"))
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = httptest.NewRequest(method, path, nil)
	}
	if xff != "" {
		req.Header.Set("X-Forwarded-For", xff)
	}
	resp, err := app.Test(req, -1)
	require.NoError(t, err)
	return resp
}

func TestReadRateLimit(t *testing.T) {
	app := limitedApp(t, config.RateLimit{PerSecond: 0.001, Burst: 2}, config.RateLimit{})
	for range 2 {
		resp := do(t, app, http.MethodGet, "/"+testDID, "")
		require.NotEqual(t, fiber.StatusTooManyRequests, resp.StatusCode)
	}
	for _, path := range []string{"/" + testDID, "/" + testDID + "/data", "/" + testDID + "/control", "/" + testDID + "/log/audit", "/registry/entries"} {
		resp := do(t, app, http.MethodGet, path, "")
		require.Equal(t, fiber.StatusTooManyRequests, resp.StatusCode, path)
		assert.Equal(t, "1000", resp.Header.Get("Retry-After"), path)
	}
	// The probes are never limited.
	for range 5 {
		for _, path := range []string{"/ping", "/health", "/ready"} {
			resp := do(t, app, http.MethodGet, path, "")
			assert.Equal(t, fiber.StatusOK, resp.StatusCode, path)
		}
	}
	// Writes have buckets of their own, and here no limit.
	resp := do(t, app, http.MethodPost, "/"+testDID, "")
	assert.NotEqual(t, fiber.StatusTooManyRequests, resp.StatusCode)
}

// A mirror polls the export from the address that its verified reads come from, and
// is stale for everybody if it gets no answer. So reads take nothing from the
// export, nor the other way round.
func TestExportHasBucketsOfItsOwn(t *testing.T) {
	limit := config.RateLimit{PerSecond: 0.001, Burst: 2}
	for _, order := range [][]string{{"/" + testDID, "/export"}, {"/export", "/registry/entries"}} {
		app := limitedApp(t, limit, config.RateLimit{})
		for _, path := range order {
			for range 2 {
				resp := do(t, app, http.MethodGet, path, "")
				require.NotEqual(t, fiber.StatusTooManyRequests, resp.StatusCode, path)
			}
			resp := do(t, app, http.MethodGet, path, "")
			require.Equal(t, fiber.StatusTooManyRequests, resp.StatusCode, path)
			assert.Equal(t, "1000", resp.Header.Get("Retry-After"), path)
		}
	}
}

func TestWriteRateLimit(t *testing.T) {
	app := limitedApp(t, config.RateLimit{PerSecond: 0.001, Burst: 1}, config.RateLimit{PerSecond: 0.5, Burst: 1})
	resp := do(t, app, http.MethodPost, "/"+testDID, "")
	require.NotEqual(t, fiber.StatusTooManyRequests, resp.StatusCode)
	resp = do(t, app, http.MethodPost, "/"+testDID, "")
	require.Equal(t, fiber.StatusTooManyRequests, resp.StatusCode)
	assert.Equal(t, "2", resp.Header.Get("Retry-After"))
	// Spending the write bucket left the read bucket alone.
	resp = do(t, app, http.MethodGet, "/"+testDID, "")
	assert.NotEqual(t, fiber.StatusTooManyRequests, resp.StatusCode)
}

func TestRateLimitOff(t *testing.T) {
	app := limitedApp(t, config.RateLimit{}, config.RateLimit{})
	for range 20 {
		require.NotEqual(t, fiber.StatusTooManyRequests, do(t, app, http.MethodGet, "/"+testDID, "").StatusCode)
		require.NotEqual(t, fiber.StatusTooManyRequests, do(t, app, http.MethodPost, "/"+testDID, "").StatusCode)
	}
}

// app.Test's peer is 0.0.0.0.
func TestRateLimitIgnoresForwardedForFromUntrustedPeer(t *testing.T) {
	app := limitedApp(t, config.RateLimit{PerSecond: 0.001, Burst: 1}, config.RateLimit{})
	require.NotEqual(t, fiber.StatusTooManyRequests, do(t, app, http.MethodGet, "/"+testDID, "203.0.113.1").StatusCode)
	// A fresh X-Forwarded-For does not buy a fresh bucket.
	require.Equal(t, fiber.StatusTooManyRequests, do(t, app, http.MethodGet, "/"+testDID, "203.0.113.2").StatusCode)
}

func TestRateLimitKeysOnForwardedForFromTrustedPeer(t *testing.T) {
	app := limitedApp(t, config.RateLimit{PerSecond: 0.001, Burst: 1}, config.RateLimit{}, "0.0.0.0/32")
	require.NotEqual(t, fiber.StatusTooManyRequests, do(t, app, http.MethodGet, "/"+testDID, "203.0.113.1").StatusCode)
	require.Equal(t, fiber.StatusTooManyRequests, do(t, app, http.MethodGet, "/"+testDID, "203.0.113.1").StatusCode)
	// Another client behind the same proxy has its own bucket.
	require.NotEqual(t, fiber.StatusTooManyRequests, do(t, app, http.MethodGet, "/"+testDID, "203.0.113.2").StatusCode)
	// A spoofed left entry does not change the key: the rightmost untrusted hop does.
	require.Equal(t, fiber.StatusTooManyRequests, do(t, app, http.MethodGet, "/"+testDID, "198.51.100.9, 203.0.113.2").StatusCode)
}
