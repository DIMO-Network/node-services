package app

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/require"
)

// A caller with a subject is limited by it; one without by address; a
// refusal is 429 with Retry-After, counted by endpoint and key kind.
func TestNewRateLimit(t *testing.T) {
	subject := func(r *http.Request) string { return r.Header.Get("X-Test-Subject") }
	h := newRateLimit("test", 1, 1, subject)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	send := func(sub string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/query", nil)
		r.RemoteAddr = "198.51.100.1:1234"
		if sub != "" {
			r.Header.Set("X-Test-Subject", sub)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	before := testutil.ToFloat64(rateLimitedTotal.WithLabelValues("test", "subject"))

	require.Equal(t, http.StatusOK, send("0xabc").Code)
	w := send("0xabc")
	require.Equal(t, http.StatusTooManyRequests, w.Code)
	require.Equal(t, "1", w.Header().Get("Retry-After"))
	require.Equal(t, before+1, testutil.ToFloat64(rateLimitedTotal.WithLabelValues("test", "subject")))

	require.Equal(t, http.StatusOK, send("0xdef").Code, "another subject")
	require.Equal(t, http.StatusOK, send("").Code, "the anonymous address bucket is separate")
	require.Equal(t, http.StatusTooManyRequests, send("").Code)
	require.Equal(t, 1.0, testutil.ToFloat64(rateLimitedTotal.WithLabelValues("test", "address")))
}

func TestNewRateLimitOff(t *testing.T) {
	h := newRateLimit("off", 0, 0, func(*http.Request) string { return "" })(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	for range 50 {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/query", nil))
		require.Equal(t, http.StatusOK, w.Code)
	}
}
