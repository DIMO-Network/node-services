package app

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gofiber/fiber/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewFiberApp_ServerLimits(t *testing.T) {
	cfg := newFiberApp().Config()
	assert.Equal(t, serverReadTimeout, cfg.ReadTimeout)
	assert.Equal(t, serverWriteTimeout, cfg.WriteTimeout)
	assert.Equal(t, serverIdleTimeout, cfg.IdleTimeout)
	assert.Equal(t, serverBodyLimit, cfg.BodyLimit)
	assert.NotZero(t, cfg.ReadTimeout, "a zero ReadTimeout is no timeout in fasthttp")
}

func TestNewFiberApp_RecoversPanics(t *testing.T) {
	app := newFiberApp()
	app.Get("/boom", func(*fiber.Ctx) error { panic("handler bug") })
	app.Get("/ok", func(c *fiber.Ctx) error { return c.SendStatus(http.StatusOK) })

	resp, err := app.Test(httptest.NewRequest(http.MethodGet, "/boom", nil))
	require.NoError(t, err, "a panicking handler must answer, not crash the server")
	defer resp.Body.Close() //nolint:errcheck // fine for tests
	assert.Equal(t, http.StatusInternalServerError, resp.StatusCode)

	resp2, err := app.Test(httptest.NewRequest(http.MethodGet, "/ok", nil))
	require.NoError(t, err)
	defer resp2.Body.Close() //nolint:errcheck // fine for tests
	assert.Equal(t, http.StatusOK, resp2.StatusCode)
}
