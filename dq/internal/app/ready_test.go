package app

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestReadyHandler proves the readiness endpoint reflects the backend check: a
// cold or catalog-down pod must report NotReady instead of the static 200 the
// liveness path returns, so it is pulled from the Service before it serves
// errors (CHD-13).
func TestReadyHandler(t *testing.T) {
	okReq := httptest.NewRequest(http.MethodGet, "/ready", nil)
	rec := httptest.NewRecorder()
	ReadyHandler(func(context.Context) error { return nil })(rec, okReq)
	assert.Equal(t, http.StatusOK, rec.Code, "ready when the catalog probe passes")

	failReq := httptest.NewRequest(http.MethodGet, "/ready", nil)
	rec = httptest.NewRecorder()
	ReadyHandler(func(context.Context) error { return errors.New("catalog unreachable") })(rec, failReq)
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code, "not ready when the catalog probe fails")
}

// TestLoadTolerantReadiness pins the cascade-breaking behavior: once the backend has been
// ready, a transient failure (pool saturated by load) stays Ready for the grace window;
// only a sustained failure reports NotReady. A cold pod that has never been ready gets no grace.
func TestLoadTolerantReadiness(t *testing.T) {
	var result error
	check := func(context.Context) error { return result }
	ready := loadTolerantReadiness(check, 0, 50*time.Millisecond) // ttl=0 → no caching
	ctx := context.Background()

	result = errors.New("catalog down")
	require.Error(t, ready(ctx), "a cold pod that never succeeded must report NotReady")

	result = nil
	require.NoError(t, ready(ctx))

	result = errors.New("pool saturated")
	require.NoError(t, ready(ctx), "a transient failure within the grace window must stay Ready")

	time.Sleep(60 * time.Millisecond)
	require.Error(t, ready(ctx), "a failure past the grace window must report NotReady")
}

// TestExitOnSustainedFailure pins the NotReady-forever escape hatch (#21):
// liveness always passes, so a pod whose DuckDB instance is poisoned parks
// Running-but-NotReady indefinitely unless sustained readiness failure exits
// the process. Any intervening success must reset the failure window.
func TestExitOnSustainedFailure(t *testing.T) {
	var result error
	fatals := 0
	check := func(context.Context) error { return result }
	catalogUp := func(context.Context) bool { return false }
	ready := exitOnSustainedFailure(check, 50*time.Millisecond, func(error) { fatals++ }, catalogUp)
	ctx := context.Background()

	result = errors.New("catalog poisoned")
	require.Error(t, ready(ctx))
	require.Error(t, ready(ctx))
	require.Equal(t, 0, fatals, "failures within the window must not exit")

	result = nil
	require.NoError(t, ready(ctx), "a success must reset the failure window")
	result = errors.New("catalog poisoned")
	require.Error(t, ready(ctx))
	time.Sleep(30 * time.Millisecond)
	require.Error(t, ready(ctx))
	require.Equal(t, 0, fatals, "the window must restart after a success")

	time.Sleep(30 * time.Millisecond)
	require.Error(t, ready(ctx))
	require.Equal(t, 1, fatals, "failing for the whole window must exit the process")
}

// TestLoadTolerantReadiness_CachesWithinTTL verifies a burst of probes reuses one backing
// result within the TTL, so the probe doesn't pile demand onto the query pool.
func TestLoadTolerantReadiness_CachesWithinTTL(t *testing.T) {
	calls := 0
	check := func(context.Context) error { calls++; return nil }
	ready := loadTolerantReadiness(check, time.Minute, time.Minute)
	ctx := context.Background()
	for range 5 {
		require.NoError(t, ready(ctx))
	}
	require.Equal(t, 1, calls, "a burst within the TTL must collapse to one backing query")
}

// failingCheck always fails; the catalog-gate tests share it.
func failingCheck(context.Context) error { return errors.New("catalog unreachable") }

// TestExitOnSustainedFailure_CatalogDownHoldsExit pins R15: a catalog outage
// past the window keeps the pod NotReady but never exits it. Exiting would put
// every pod into CrashLoopBackOff (a cold boot can't ATTACH an unreachable
// catalog) and make recovery lag the catalog by up to the 5m backoff cap.
func TestExitOnSustainedFailure_CatalogDownHoldsExit(t *testing.T) {
	var fatals, pings atomic.Int32
	down := func(context.Context) bool { pings.Add(1); return true }
	ready := exitOnSustainedFailure(failingCheck, 20*time.Millisecond, func(error) { fatals.Add(1) }, down)
	ctx := context.Background()

	require.Error(t, ready(ctx))
	time.Sleep(30 * time.Millisecond)
	for range 3 {
		require.Error(t, ready(ctx), "a catalog outage still reports NotReady")
	}
	require.Equal(t, int32(0), fatals.Load(), "a catalog outage past the window must not exit")
	require.Equal(t, int32(3), pings.Load(), "the catalog is asked again on every probe past the window")
}

// TestExitOnSustainedFailure_CatalogReachableExits is the other half of review
// focus 5: the catalog answers but readiness keeps failing (a wedged DuckDB
// instance), so the backstop must still exit.
func TestExitOnSustainedFailure_CatalogReachableExits(t *testing.T) {
	var fatals atomic.Int32
	up := func(context.Context) bool { return false }
	ready := exitOnSustainedFailure(failingCheck, 20*time.Millisecond, func(error) { fatals.Add(1) }, up)
	ctx := context.Background()

	require.Error(t, ready(ctx))
	time.Sleep(30 * time.Millisecond)
	require.Error(t, ready(ctx))
	require.Equal(t, int32(1), fatals.Load(), "a reachable catalog with a failing check past the window must exit")
}

// TestExitOnSustainedFailure_CatalogRecoversCheckStillFailing: the catalog
// comes back mid-outage but readiness does not. The window is measured from
// the first failure, so the first probe after the catalog answers exits.
func TestExitOnSustainedFailure_CatalogRecoversCheckStillFailing(t *testing.T) {
	var fatals atomic.Int32
	var catalogDown atomic.Bool
	catalogDown.Store(true)
	down := func(context.Context) bool { return catalogDown.Load() }
	ready := exitOnSustainedFailure(failingCheck, 20*time.Millisecond, func(error) { fatals.Add(1) }, down)
	ctx := context.Background()

	require.Error(t, ready(ctx))
	time.Sleep(30 * time.Millisecond)
	require.Error(t, ready(ctx))
	require.Equal(t, int32(0), fatals.Load(), "no exit while the catalog is down")

	catalogDown.Store(false)
	require.Error(t, ready(ctx))
	require.Equal(t, int32(1), fatals.Load(), "exit on the first probe after the catalog answers, the window having passed")
}

// TestExitOnSustainedFailure_CatalogPingGetsLiveContext: the probe ctx is
// usually spent by the time the window check runs (a hung check waits out the
// probe timeout). The catalog ping must get a live ctx of its own, or it fails
// at once, reports the catalog down, and the backstop never fires.
func TestExitOnSustainedFailure_CatalogPingGetsLiveContext(t *testing.T) {
	var fatals atomic.Int32
	var sawDone atomic.Bool
	down := func(ctx context.Context) bool {
		if ctx.Err() != nil {
			sawDone.Store(true)
			return true
		}
		return false
	}
	ready := exitOnSustainedFailure(failingCheck, 20*time.Millisecond, func(error) { fatals.Add(1) }, down)
	spent, cancel := context.WithCancel(context.Background())
	cancel()

	require.Error(t, ready(spent))
	time.Sleep(30 * time.Millisecond)
	require.Error(t, ready(spent))
	require.False(t, sawDone.Load(), "catalogDown must not inherit the probe's spent ctx")
	require.Equal(t, int32(1), fatals.Load())
}

// TestExitOnSustainedFailure_NilCatalogDown keeps the old behaviour when no
// catalog gate is wired.
func TestExitOnSustainedFailure_NilCatalogDown(t *testing.T) {
	var fatals atomic.Int32
	ready := exitOnSustainedFailure(failingCheck, 20*time.Millisecond, func(error) { fatals.Add(1) }, nil)
	require.Error(t, ready(context.Background()))
	time.Sleep(30 * time.Millisecond)
	require.Error(t, ready(context.Background()))
	require.Equal(t, int32(1), fatals.Load())
}

// hungCheck blocks until release is closed (ignoring its ctx, as DuckDB's
// ExecContext does on a blackholed catalog) and counts how many checks started.
type hungCheck struct {
	calls   atomic.Int32
	release chan struct{}
	result  error
}

func newHungCheck() *hungCheck { return &hungCheck{release: make(chan struct{})} }

func (h *hungCheck) check(context.Context) error {
	h.calls.Add(1)
	<-h.release
	return h.result
}

// TestReadyHandler_HungCheckReturns503 pins the handler's own timer: a check
// that ignores its ctx must not hang the probe past the timeout.
func TestReadyHandler_HungCheckReturns503(t *testing.T) {
	h := newHungCheck()
	defer close(h.release)
	handler := readyHandler(h.check, 50*time.Millisecond)

	start := time.Now()
	rec := httptest.NewRecorder()
	handler(rec, httptest.NewRequest(http.MethodGet, "/ready", nil))
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code, "a hung check reports NotReady")
	assert.Less(t, time.Since(start), time.Second, "the handler returns on its own timer, not when the check does")
}

// TestReadyHandler_SingleFlightWhileHung pins that probes can't drain the
// DuckDB pool: while one backing check hangs (holding a pooled connection),
// later probes return 503 and start no second check. Once it finishes, the
// next probe starts a fresh one.
func TestReadyHandler_SingleFlightWhileHung(t *testing.T) {
	h := newHungCheck()
	handler := readyHandler(singleFlight(h.check, time.Minute), 50*time.Millisecond)
	probe := func() int {
		rec := httptest.NewRecorder()
		handler(rec, httptest.NewRequest(http.MethodGet, "/ready", nil))
		return rec.Code
	}

	assert.Equal(t, http.StatusServiceUnavailable, probe())
	var wg sync.WaitGroup
	for range 5 {
		wg.Go(func() {
			assert.Equal(t, http.StatusServiceUnavailable, probe())
		})
	}
	wg.Wait()
	require.Equal(t, int32(1), h.calls.Load(), "no second check while one is in flight")

	close(h.release) // the hung check finally returns nil
	// A probe right after the release may still join the old flight (200 with
	// one call) before it clears; keep probing until one has started a fresh
	// check. Each probe starts at most one, so the count lands on exactly 2.
	require.Eventually(t, func() bool { return probe() == http.StatusOK && h.calls.Load() == 2 },
		time.Second, 5*time.Millisecond, "a new check starts once the hung one is done")
}

// joinSpy is a ctx that signals the first time Done is called. singleFlight
// calls Done only in its final select, after the caller has started or joined
// the flight, so joined closing means the caller is waiting on that flight.
type joinSpy struct {
	context.Context
	once   sync.Once
	joined chan struct{}
}

func newJoinSpy() *joinSpy {
	return &joinSpy{Context: context.Background(), joined: make(chan struct{})}
}

func (j *joinSpy) Done() <-chan struct{} {
	j.once.Do(func() { close(j.joined) })
	return j.Context.Done()
}

// TestSingleFlight_SharesResult: concurrent callers share one backing check
// and all see its error.
func TestSingleFlight_SharesResult(t *testing.T) {
	h := newHungCheck()
	h.result = errors.New("catalog poisoned")
	sf := singleFlight(h.check, time.Minute)

	errs := make(chan error, 4)
	var joined sync.WaitGroup
	for range 4 {
		ctx := newJoinSpy()
		joined.Add(1)
		go func() { errs <- sf(ctx) }()
		go func() { <-ctx.joined; joined.Done() }()
	}
	joined.Wait() // every caller is waiting on the in-flight check
	close(h.release)
	for range 4 {
		require.ErrorIs(t, <-errs, h.result)
	}
	require.Equal(t, int32(1), h.calls.Load())
}

// TestSingleFlight_CheckGetsDetachedContext: the backing check must outlive
// the caller that started it (other probes may be waiting on it), so the
// caller's cancellation doesn't reach it; its own timeout does.
// A check that panics fails the probe instead of crashing the process from
// the flight goroutine, and the next probe starts a fresh check.
func TestSingleFlight_PanicFailsCheck(t *testing.T) {
	var calls atomic.Int32
	check := singleFlight(func(context.Context) error {
		if calls.Add(1) == 1 {
			panic("duckdb exploded")
		}
		return nil
	}, time.Second)
	err := check(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "duckdb exploded")
	require.NoError(t, check(context.Background()), "the flight is cleared after a panic")
	assert.Equal(t, int32(2), calls.Load())
}

func TestSingleFlight_CheckGetsDetachedContext(t *testing.T) {
	got := make(chan context.Context, 1)
	sf := singleFlight(func(ctx context.Context) error { got <- ctx; <-ctx.Done(); return ctx.Err() }, 30*time.Millisecond)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.Error(t, sf(ctx), "a caller with a done ctx gets an error at once")
	checkCtx := <-got
	_, hasDeadline := checkCtx.Deadline()
	require.True(t, hasDeadline, "the backing check carries its own timeout")
	select {
	case <-checkCtx.Done():
		require.ErrorIs(t, checkCtx.Err(), context.DeadlineExceeded, "ended by its own timeout, not the caller's cancel")
	case <-time.After(time.Second):
		t.Fatal("the backing check's ctx never expired")
	}
}

// TestPingCatalog covers the catalog gate without a real Postgres: a file
// catalog and an unparseable DSN are "not down" (the backstop keeps today's
// behaviour), while a refused port and a blackholed listener (TCP open,
// nothing answering, as with a paused PG) are "down" within the ping timeout.
func TestPingCatalog(t *testing.T) {
	ctx := context.Background()
	assert.False(t, pingCatalog(ctx, "/var/lib/dq/catalog.db"), "a file catalog is never down")
	assert.False(t, pingCatalog(ctx, ""), "no catalog DSN is never down")
	assert.False(t, pingCatalog(ctx, "postgres://h:notaport/db"), "an unparseable DSN keeps the backstop armed")

	refused, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := refused.Addr().String()
	require.NoError(t, refused.Close())
	assert.True(t, pingCatalog(ctx, "postgres://u@"+addr+"/db?sslmode=disable"), "a refused catalog is down")

	blackhole, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = blackhole.Close() }()
	go func() {
		var held []net.Conn // hold them open, never answer
		defer func() {
			for _, c := range held {
				_ = c.Close()
			}
		}()
		for {
			c, err := blackhole.Accept()
			if err != nil {
				return
			}
			held = append(held, c)
		}
	}()
	host, port, err := net.SplitHostPort(blackhole.Addr().String())
	require.NoError(t, err)
	short, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	assert.True(t, pingCatalog(short, "host="+host+" port="+port+" dbname=db user=u sslmode=disable"), "a blackholed catalog is down")
	assert.Less(t, time.Since(start), 2*time.Second, "the ping honours its deadline")
}

// TestCatalogPingConfig_DropsLibpqOnlyOptions: pgx forwards unknown DSN keys
// to the server as runtime parameters, and Postgres rejects libpq client
// options like keepalives as unrecognized. If those reached the server, every
// ping would be a refused login instead of a real connect + ping.
func TestCatalogPingConfig_DropsLibpqOnlyOptions(t *testing.T) {
	cfg, err := catalogPingConfig("host=h dbname=db user=u keepalives=1 keepalives_idle=30 keepalives_interval=10 keepalives_count=3 tcp_user_timeout=5000 application_name=dq")
	require.NoError(t, err)
	for _, k := range []string{"keepalives", "keepalives_idle", "keepalives_interval", "keepalives_count", "tcp_user_timeout"} {
		assert.NotContains(t, cfg.RuntimeParams, k)
	}
	assert.Equal(t, "dq", cfg.RuntimeParams["application_name"], "real runtime parameters are kept")
}

// TestReadiness_HungCheckGatedExit wires the chain app.go builds (singleFlight
// inside exitOnSustainedFailure) around a check that hangs forever. Before,
// a hung check never returned an error, so the backstop never fired. Now each
// probe reports it as a failure on time: with the catalog unreachable (a
// blackholed PG) the pod stays NotReady and doesn't exit; with the catalog
// answering (a real wedge) it exits once the window has passed.
func TestReadiness_HungCheckGatedExit(t *testing.T) {
	for _, tc := range []struct {
		name string
		down bool
		exit bool
	}{
		{"catalog unreachable: stay NotReady", true, false},
		{"catalog reachable: exit", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHungCheck()
			defer close(h.release)
			var fatals atomic.Int32
			down := func(context.Context) bool { return tc.down }
			ready := exitOnSustainedFailure(singleFlight(h.check, time.Minute), 30*time.Millisecond,
				func(error) { fatals.Add(1) }, down)
			handler := readyHandler(ready, 20*time.Millisecond)
			for range 4 {
				rec := httptest.NewRecorder()
				handler(rec, httptest.NewRequest(http.MethodGet, "/ready", nil))
				require.Equal(t, http.StatusServiceUnavailable, rec.Code)
			}
			if tc.exit {
				// fatal exits in production; here every probe past the window calls it.
				require.Eventually(t, func() bool { return fatals.Load() > 0 }, time.Second, 5*time.Millisecond)
			} else {
				time.Sleep(20 * time.Millisecond) // let the last probe's goroutine finish
				require.Zero(t, fatals.Load())
			}
			require.Equal(t, int32(1), h.calls.Load(), "one backing check for every probe while it hangs")
		})
	}
}

// TestPingCatalog_Postgres checks a reachable catalog reads as up, including
// with the libpq keepalive options the catalog DSN may carry. Skips unless
// PG_CATALOG_DSN is set, like the dq/tests Postgres-catalog tests.
func TestPingCatalog_Postgres(t *testing.T) {
	dsn := os.Getenv("PG_CATALOG_DSN")
	if dsn == "" {
		t.Skip("set PG_CATALOG_DSN to run the Postgres catalog ping test")
	}
	require.False(t, pingCatalog(context.Background(), dsn), "a reachable catalog is not down")
	sep := " "
	if strings.Contains(dsn, "://") {
		sep = "?"
		if strings.Contains(dsn, "?") {
			sep = "&"
		}
	}
	opts := "keepalives=1 keepalives_idle=30 keepalives_interval=10 keepalives_count=3"
	if sep != " " {
		opts = strings.ReplaceAll(opts, " ", "&")
	}
	require.False(t, pingCatalog(context.Background(), dsn+sep+opts), "keepalive options must not make a reachable catalog look down")
}

// pgErrorServer is a fake Postgres that answers every startup with an
// ErrorResponse carrying code, the way a real server rejects a login.
func pgErrorServer(t *testing.T, code string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				be := pgproto3.NewBackend(c, c)
				if _, err := be.ReceiveStartupMessage(); err != nil {
					return
				}
				be.Send(&pgproto3.ErrorResponse{Severity: "FATAL", Code: code, Message: "rejected by test server"})
				_ = be.Flush()
			}(c)
		}
	}()
	return "postgres://u@" + ln.Addr().String() + "/db?sslmode=disable"
}

// TestPingCatalog_ServerErrorIsReachable: a server that answers with a
// Postgres error (bad password, unknown database or runtime parameter, too
// many connections) is reachable. Calling that "down" would hold the exit
// forever on a config or capacity problem a restart might fix, silently
// disarming the backstop. The 57P0x shutdown/startup codes are the exception:
// the catalog is going down or not up yet, which is the outage case.
func TestPingCatalog_ServerErrorIsReachable(t *testing.T) {
	ctx := context.Background()
	for _, code := range []string{"28P01", "3D000", "42704", "53300"} {
		assert.False(t, pingCatalog(ctx, pgErrorServer(t, code)), "SQLSTATE %s: the server answered, so the catalog is reachable", code)
	}
	for _, code := range []string{"57P01", "57P02", "57P03"} {
		assert.True(t, pingCatalog(ctx, pgErrorServer(t, code)), "SQLSTATE %s: the catalog is shutting down or starting up", code)
	}
}
