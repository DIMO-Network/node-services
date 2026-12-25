package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/DIMO-Network/node-services/internal/httpmw"
)

func TestWaitBusy(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := waitBusy(ctx, "it", 1, 429, nil)
	assert.ErrorIs(t, err, context.Canceled)
	for _, c := range []struct {
		status, try int
		after       string
		want        time.Duration // 0: not again
	}{
		{200, 1, "", 0}, {400, 1, "1", 0}, {500, 1, "1", 0},
		{429, 1, "", time.Second}, {503, 1, "soon", time.Second}, {429, 1, "7", 7 * time.Second}, {429, 1, "60", time.Minute},
		{429, 2, "1", 2 * time.Second}, {429, 4, "1", 8 * time.Second},
		{429, maxTries, "1", 0}, {429, 1, "3600", 0},
	} {
		waits := noWait(t)
		again, err := waitBusy(t.Context(), "it", c.try, c.status, http.Header{"Retry-After": {c.after}})
		require.NoError(t, err)
		assert.Equal(t, c.want > 0, again, "%+v", c)
		if again {
			assert.Equal(t, []time.Duration{c.want}, *waits, "%+v", c)
		}
	}
}

// A fleet's run goes to its end at a directory that takes a few operations at a time, says
// how far it is, and goes on where it was stopped.
func TestDelete_AFleetAtALimitedDirectory(t *testing.T) {
	w := newRelayWorld(t)
	var cars []string
	for range everyVehicles + 15 {
		cars = append(cars, w.car())
	}
	to, err := url.Parse(w.f.Directory.BaseURL())
	require.NoError(t, err)
	proxy := httputil.NewSingleHostReverseProxy(to)
	limited := httpmw.RateLimit{PerSecond: 100, Burst: 5}.Middleware()(proxy)
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			limited.ServeHTTP(rw, r)
			return
		}
		proxy.ServeHTTP(rw, r)
	}))
	t.Cleanup(srv.Close)
	var waited atomic.Int64
	old := retryWait
	t.Cleanup(func() { retryWait = old })
	retryWait = func(_ context.Context, d time.Duration) error {
		waited.Add(1)
		time.Sleep(d / 20)
		return nil
	}
	w.f.Directory = newDirectory(srv.URL)

	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	out := &stopAt{at: "vehicles done", stop: stop}
	assert.ErrorIs(t, deleteAll(ctx, w.f.Directory, cars, control.DeleteModeHard, yes, out), context.Canceled)
	assert.Contains(t, out.String(), "-- 50 of 65 looked up\n")
	assert.Contains(t, out.String(), "-- 50 of 65 vehicles done\n")
	assert.Equal(t, everyVehicles, strings.Count(out.String(), " deleted, and its data"))
	assert.NotContains(t, out.String(), "FAILED")
	assert.Positive(t, waited.Load())

	again, err := w.delete(control.DeleteModeHard, yes, cars...)
	require.NoError(t, err, again)
	assert.Contains(t, again, "Deleted already: 50 vehicles.")
	for _, car := range cars {
		assert.True(t, w.stateOf(car).HardDeleted)
	}
}

// stopAt stops once at was written.
type stopAt struct {
	bytes.Buffer
	at   string
	stop func()
}

func (s *stopAt) Write(b []byte) (int, error) {
	if strings.Contains(string(b), s.at) {
		s.stop()
	}
	return s.Buffer.Write(b)
}
