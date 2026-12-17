package httpmw

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/require"
)

func ok() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
}

func hit(h http.Handler, remote, caller string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "/query", nil)
	r.RemoteAddr = remote
	if caller != "" {
		r.Header.Set("X-Test-Caller", caller)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func testLimit() RateLimit {
	return RateLimit{
		PerSecond: 0.5, Burst: 2,
		Key: func(r *http.Request) string { return r.Header.Get("X-Test-Caller") },
	}
}

func TestRateLimitKeysByCallerThenAddress(t *testing.T) {
	h := testLimit().Middleware()(ok())

	// A caller is counted by its key, wherever it connects from.
	require.Equal(t, http.StatusOK, hit(h, "198.51.100.1:1", "sub-a").Code)
	require.Equal(t, http.StatusOK, hit(h, "198.51.100.2:1", "sub-a").Code)
	w := hit(h, "198.51.100.3:1", "sub-a")
	require.Equal(t, http.StatusTooManyRequests, w.Code)
	require.Equal(t, "2", w.Header().Get("Retry-After"))

	// Another caller from the same address has its own bucket.
	require.Equal(t, http.StatusOK, hit(h, "198.51.100.1:1", "sub-b").Code)

	// Anonymous requests are counted by address, apart from callers.
	require.Equal(t, http.StatusOK, hit(h, "198.51.100.1:1", "").Code)
	require.Equal(t, http.StatusOK, hit(h, "198.51.100.1:2", "").Code)
	require.Equal(t, http.StatusTooManyRequests, hit(h, "198.51.100.1:3", "").Code)
	require.Equal(t, http.StatusOK, hit(h, "198.51.100.9:1", "").Code)
}

// A caller key that happens to look like an address never shares the
// address's bucket.
func TestRateLimitNamespaces(t *testing.T) {
	h := testLimit().Middleware()(ok())
	require.Equal(t, http.StatusOK, hit(h, "198.51.100.1:1", "198.51.100.1").Code)
	require.Equal(t, http.StatusOK, hit(h, "198.51.100.1:1", "198.51.100.1").Code)
	require.Equal(t, http.StatusOK, hit(h, "198.51.100.1:1", "").Code, "the address bucket is separate")
}

// Behind a trusted proxy the address is the forwarded client's.
func TestRateLimitUsesClientIP(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	h := ClientIP(trusted)(testLimit().Middleware()(ok()))
	send := func(xff string) int {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = "10.1.2.3:443"
		r.Header.Set("X-Forwarded-For", xff)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	require.Equal(t, http.StatusOK, send("203.0.113.1"))
	require.Equal(t, http.StatusOK, send("203.0.113.1"))
	require.Equal(t, http.StatusTooManyRequests, send("203.0.113.1"))
	require.Equal(t, http.StatusOK, send("203.0.113.2"), "a different client behind the same proxy")
}

func TestRateLimitReject(t *testing.T) {
	l := testLimit()
	l.Burst = 1
	l.Reject = func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) }
	h := l.Middleware()(ok())
	require.Equal(t, http.StatusOK, hit(h, "198.51.100.1:1", "").Code)
	w := hit(h, "198.51.100.1:1", "")
	require.Equal(t, http.StatusTeapot, w.Code)
	require.Equal(t, "2", w.Header().Get("Retry-After"), "Retry-After is set before Reject runs")
}

func TestRateLimitOff(t *testing.T) {
	h := RateLimit{}.Middleware()(ok())
	for range 100 {
		require.Equal(t, http.StatusOK, hit(h, "198.51.100.1:1", "").Code)
	}
}

func TestParseRateLimit(t *testing.T) {
	for name, tc := range map[string]struct {
		rps, burst string
		wantRPS    float64
		wantBurst  int
		wantErr    bool
	}{
		"defaults":           {"", "", 20, 40, false},
		"set":                {"5", "7", 5, 7, false},
		"fractional":         {"0.5", "", 0.5, 40, false},
		"off":                {"0", "", 0, 40, false},
		"zero burst derives": {"3", "0", 3, 6, false},
		"spaces":             {" 4 ", " 9 ", 4, 9, false},
		"negative rps":       {"-1", "", 0, 0, true},
		"malformed rps":      {"five", "", 0, 0, true},
		"inf":                {"Inf", "", 0, 0, true},
		"negative burst":     {"1", "-2", 0, 0, true},
		"malformed burst":    {"1", "1.5", 0, 0, true},
	} {
		t.Run(name, func(t *testing.T) {
			rps, burst, err := ParseRateLimit(tc.rps, tc.burst, 20, 40)
			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.wantRPS, rps)
			require.Equal(t, tc.wantBurst, burst)
		})
	}
}

func TestParseTrustedProxies(t *testing.T) {
	got, err := ParseTrustedProxies(" 10.0.0.0/8, 192.0.2.7 ,,2001:db8::/32")
	require.NoError(t, err)
	require.Equal(t, []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("192.0.2.7/32"),
		netip.MustParsePrefix("2001:db8::/32"),
	}, got)

	got, err = ParseTrustedProxies("")
	require.NoError(t, err)
	require.Empty(t, got)

	_, err = ParseTrustedProxies("10.0.0.0/8,not-an-ip")
	require.Error(t, err)
}
