package exchange

import (
	"net/http"
	"testing"

	"github.com/DIMO-Network/node-services/internal/httpmw"
	"github.com/stretchr/testify/require"
)

// POST /exchange is limited per verified caller DID: over the burst is 429
// rate_limited with Retry-After, another caller keeps its own budget, and a
// request whose identity token fails verification never reaches the limiter.
func TestExchangeRateLimitPerCaller(t *testing.T) {
	e := newEnvWithLimit(t, httpmw.RateLimit{PerSecond: 0.01, Burst: 2})
	alice := e.identity(t, "did:dimo:alice")

	// No proof: the request passes the limiter and stops at the DPoP check.
	for range 2 {
		status, _ := e.exchange(t, alice, false, map[string]any{})
		require.Equal(t, http.StatusBadRequest, status)
	}
	resp, out := e.exchangeResponse(t, alice, false, map[string]any{})
	require.Equal(t, http.StatusTooManyRequests, resp.StatusCode)
	require.Equal(t, "rate_limited", out["error"])
	require.Equal(t, "100", resp.Header.Get("Retry-After"))

	status, _ := e.exchange(t, e.identity(t, "did:dimo:bob"), false, map[string]any{})
	require.Equal(t, http.StatusBadRequest, status, "another caller has its own bucket")

	status, _ = e.exchange(t, "not-a-token", false, map[string]any{})
	require.Equal(t, http.StatusUnauthorized, status, "an unverified caller is refused before the limiter")
}
