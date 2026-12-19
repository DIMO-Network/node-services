package server

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
)

// recoverMiddleware must turn a handler panic into a 500 (and not let the panic
// escape ServeHTTP), so a bug in any handler degrades one request, not the connection.
func TestRecoverMiddleware_TurnsPanicInto500(t *testing.T) {
	panicker := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("boom") })
	h := recoverMiddleware(zerolog.Nop())(panicker)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/x", nil)) // must not panic
	require.Equal(t, http.StatusInternalServerError, rec.Code)
}

func TestRemoteLimiter_BoundedKeys(t *testing.T) {
	t.Parallel()
	l := newRemoteLimiter(1000, 5)
	for i := range limiterMaxKeys + 5000 {
		l.allow(fmt.Sprintf("key-%d", i))
	}
	total := 0
	for i := range l.shards {
		l.shards[i].mu.Lock()
		total += len(l.shards[i].limiters)
		l.shards[i].mu.Unlock()
	}
	require.LessOrEqual(t, total, limiterMaxKeys, "limiter map stays bounded")
}

func TestRemoteLimiter_EvictionKeepsHotBuckets(t *testing.T) {
	t.Parallel()
	l := newRemoteLimiter(0.001, 2) // hot buckets refill ~never
	// Drain one bucket so it is visibly hot.
	require.True(t, l.allow("hot"))
	require.True(t, l.allow("hot"))
	require.False(t, l.allow("hot"))

	s := l.shard("hot")
	s.mu.Lock()
	s.evictLocked(l.burst)
	_, hotKept := s.limiters["hot"]
	s.mu.Unlock()
	require.True(t, hotKept, "non-refilled bucket survives idle eviction")
	require.False(t, l.allow("hot"), "hot remote stays limited across eviction")
}

func requestCount(listener, code string) float64 {
	return testutil.ToFloat64(httpRequests.WithLabelValues(listener, code))
}

func TestObserveMiddleware_CodeBuckets(t *testing.T) {
	for _, tc := range []struct {
		status int
		code   string
	}{
		{200, "2xx"}, {202, "2xx"}, {403, "4xx"}, {413, "4xx"}, {429, "429"}, {500, "5xx"}, {503, "503"},
	} {
		t.Run(tc.code, func(t *testing.T) {
			listener := "obs-" + strconv.Itoa(tc.status)
			h := observeMiddleware(listener, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
			}))
			h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
			require.Equal(t, 1.0, requestCount(listener, tc.code))
		})
	}
}

func TestObserveMiddleware_ImplicitOKAndPanic(t *testing.T) {
	h := observeMiddleware("obs-implicit", nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("x"))
	}))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
	require.Equal(t, 1.0, requestCount("obs-implicit", "2xx"))

	p := recoverMiddleware(zerolog.Nop())(observeMiddleware("obs-panic", nil)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic("boom")
	})))
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	require.Equal(t, 500, rec.Code)
	require.Equal(t, 1.0, requestCount("obs-panic", "5xx"))
}

// The wrapper must not hide http.Flusher or the ResponseController.
func TestObserveMiddleware_KeepsFlush(t *testing.T) {
	var flushErr error
	h := observeMiddleware("obs-flush", nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		flushErr = http.NewResponseController(w).Flush()
		_, isFlusher := w.(http.Flusher)
		require.True(t, isFlusher)
	}))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
	require.NoError(t, flushErr)
	require.Equal(t, 1.0, requestCount("obs-flush", "2xx"))
}

// A request the rate limiter refuses is counted both as a 429 and as an
// admission din could not take.
func TestRateLimitedRequestIsCounted(t *testing.T) {
	before := testutil.ToFloat64(AdmitTotal.WithLabelValues(OutcomeUnavailable))
	h := observeMiddleware("obs-rl", nil)(rateLimitMiddleware(0.001, 1, remoteIPKey, func() { CountAdmit(OutcomeUnavailable) })(
		http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})))
	for range 3 {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
	}
	require.Equal(t, 1.0, requestCount("obs-rl", "2xx"))
	require.Equal(t, 2.0, requestCount("obs-rl", "429"))
	require.Equal(t, 2.0, testutil.ToFloat64(AdmitTotal.WithLabelValues(OutcomeUnavailable))-before)
}

// A panic is a request din could not take: the connection listener counts it
// as unavailable, once, and a clean request does not call the hook.
func TestObserveMiddleware_PanicHook(t *testing.T) {
	calls := 0
	panicker := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("boom") })
	h := recoverMiddleware(zerolog.Nop())(observeMiddleware("obs-hook", func() { calls++ })(panicker))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	require.Equal(t, 500, rec.Code)
	require.Equal(t, 1, calls)

	ok := observeMiddleware("obs-hook", func() { calls++ })(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	ok.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
	require.Equal(t, 1, calls)
}

// A request with no verified client certificate is a 401 counted once as not_relay.
func TestCertSourceHandler_NoCertCountsNotRelay(t *testing.T) {
	before := testutil.ToFloat64(AdmitTotal.WithLabelValues(OutcomeNotRelay))
	h := certSourceHandler(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("must not be reached") }))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	require.Equal(t, http.StatusUnauthorized, rec.Code)
	require.Equal(t, 1.0, testutil.ToFloat64(AdmitTotal.WithLabelValues(OutcomeNotRelay))-before)
}
