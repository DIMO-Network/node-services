package app

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/DIMO-Network/node-services/vt/internal/auth"
	"github.com/gofiber/fiber/v2"
	"github.com/stretchr/testify/require"
)

// rateLimitedApp fronts one route with a stand-in for auth.Middleware (the
// X-Test-Caller header plays the verified DID) and the API limit.
func rateLimitedApp(perSecond float64, burst int) *fiber.App {
	app := newFiberApp()
	api := app.Use(func(c *fiber.Ctx) error {
		if did := c.Get("X-Test-Caller"); did != "" {
			c.Locals(auth.CallerKey, did)
		}
		return c.Next()
	})
	api.Use(apiRateLimit(perSecond, burst))
	api.Get("/v1/webhooks", func(c *fiber.Ctx) error { return c.SendStatus(http.StatusOK) })
	return app
}

func get(t *testing.T, app *fiber.App, caller string) *http.Response {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/v1/webhooks", nil)
	if caller != "" {
		req.Header.Set("X-Test-Caller", caller)
	}
	resp, err := app.Test(req)
	require.NoError(t, err)
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

func TestAPIRateLimit_PerCaller(t *testing.T) {
	app := rateLimitedApp(0.5, 2)
	alice := "did:erc721:137:0xbA5738a18d83D41847dfFbDC6101d37C69c9B0cF:1"

	require.Equal(t, http.StatusOK, get(t, app, alice).StatusCode)
	require.Equal(t, http.StatusOK, get(t, app, alice).StatusCode)
	resp := get(t, app, alice)
	require.Equal(t, http.StatusTooManyRequests, resp.StatusCode)
	require.Equal(t, "2", resp.Header.Get(fiber.HeaderRetryAfter))

	require.Equal(t, http.StatusOK, get(t, app, "did:ethr:0xabc").StatusCode, "another caller has its own bucket")
}

func TestAPIRateLimit_Off(t *testing.T) {
	app := rateLimitedApp(0, 0)
	for range 20 {
		require.Equal(t, http.StatusOK, get(t, app, "did:ethr:0xabc").StatusCode)
	}
}
