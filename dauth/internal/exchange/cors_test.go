package exchange

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
)

// withCORS wraps a stand-in exchange the way NewSurface does.
func corsSurface(origins []string) http.Handler {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("WWW-Authenticate", `DPoP error="invalid_token"`)
		w.WriteHeader(http.StatusUnauthorized)
	})
	return withCORS(origins, next)
}

func TestExchangeCORSPreflightFromAllowedOrigin(t *testing.T) {
	h := corsSurface([]string{"https://login.dev.dimo.org"})
	req := httptest.NewRequest(http.MethodOptions, "/exchange", nil)
	req.Header.Set("Origin", "https://login.dev.dimo.org")
	req.Header.Set("Access-Control-Request-Method", "POST")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusNoContent, rec.Code)
	assert.Equal(t, "https://login.dev.dimo.org", rec.Header().Get("Access-Control-Allow-Origin"))
	assert.Contains(t, rec.Header().Get("Access-Control-Allow-Methods"), "POST")
	for _, h := range []string{"Authorization", "Content-Type", "DPoP"} {
		assert.Contains(t, rec.Header().Get("Access-Control-Allow-Headers"), h)
	}
	assert.Contains(t, rec.Header().Values("Vary"), "Origin")
}

func TestExchangeCORSOnTheRealResponse(t *testing.T) {
	h := corsSurface([]string{"https://login.dev.dimo.org"})
	req := httptest.NewRequest(http.MethodPost, "/exchange", nil)
	req.Header.Set("Origin", "https://login.dev.dimo.org")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
	assert.Equal(t, "https://login.dev.dimo.org", rec.Header().Get("Access-Control-Allow-Origin"))
	exposed := rec.Header().Get("Access-Control-Expose-Headers")
	assert.Contains(t, exposed, "Retry-After")
	assert.Contains(t, exposed, "WWW-Authenticate")
}

func TestExchangeCORSOtherOriginGetsNone(t *testing.T) {
	h := corsSurface([]string{"https://login.dev.dimo.org"})
	req := httptest.NewRequest(http.MethodOptions, "/exchange", nil)
	req.Header.Set("Origin", "https://evil.example")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	assert.Empty(t, rec.Header().Get("Access-Control-Allow-Origin"))
	assert.NotEqual(t, http.StatusNoContent, rec.Code)
}

func TestExchangeCORSUnsetSendsNoHeaders(t *testing.T) {
	h := corsSurface(nil)
	req := httptest.NewRequest(http.MethodPost, "/exchange", nil)
	req.Header.Set("Origin", "https://login.dev.dimo.org")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	assert.Empty(t, rec.Header().Get("Access-Control-Allow-Origin"))
	assert.Empty(t, rec.Header().Values("Vary"))
}
