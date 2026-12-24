package app

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/DIMO-Network/node-services/dq/internal/service/duck"
	"github.com/DIMO-Network/node-services/internal/pgdsn"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// readyProbeTimeout bounds the catalog readiness query so a wedged catalog
// surfaces as NotReady rather than hanging the probe. ReadyHandler enforces it
// on its own timer: on a blackholed catalog DuckDB's ExecContext ignores its
// ctx and can block for minutes.
const readyProbeTimeout = 2 * time.Second

// catalogPingTimeout bounds pingCatalog's direct Postgres connect + ping.
const catalogPingTimeout = 2 * time.Second

// readyCacheTTL collapses a burst of probes into one backing catalog query so the
// readiness check doesn't pile demand onto the shared query pool.
const readyCacheTTL = 3 * time.Second

// readyGraceWindow keeps a pod Ready through a TRANSIENT readiness failure once the
// backend has succeeded at least once — a probe that times out because the connection
// pool is saturated by query load (not a wedged catalog) is load, not ill health.
// Without it, query load alone flips a healthy pod to NotReady; Kubernetes sheds its
// traffic to siblings, they saturate, and the failure cascades across the fleet. Only a
// SUSTAINED failure (no success within the window) reports NotReady; a cold pod that has
// never been ready gets no grace (correctly NotReady until first success).
//
// 60s, not 20s (C9): the catalog is a SHARED dependency, so a >window blip flips the
// WHOLE query fleet NotReady simultaneously — Kubernetes then de-endpoints every pod at
// once, turning a brief blip into a total outage. 60s rides out any transient catalog
// hiccup (Postgres failover, S3 slow-start, connection recycle) while still bounding how
// long a pod serves stale reads well under any real outage's response time.
const readyGraceWindow = 60 * time.Second

// readySustainedFailureExit is how long readiness may fail CONTINUOUSLY (no
// successful backing probe at all) before the process exits so the pod
// supervisor restarts it. Liveness probes the mon port and always passes, so
// without this a pod whose DuckDB instance was poisoned by the
// din-maintenance/inlined-data collision (#21) parks Running-but-NotReady
// indefinitely — 0/1, x100+ probe failures, healed only by manual deletion.
// 5m is far past the 60s cascade grace (this is real ill health, not load)
// yet bounds the outage. The exit is held while the catalog Postgres itself is
// unreachable (see exitOnSustainedFailure): a restart can't fix that, a cold
// boot can't ATTACH an unreachable catalog, and the whole fleet would land in
// CrashLoopBackOff with recovery lagging the catalog by up to the 5m backoff
// cap. A running pod heals on its own once the catalog returns (connection
// recycling re-bootstraps the attach). The poison-class errors additionally
// self-heal faster via the driver-level recovery (duck/poison.go); this is the
// backstop for everything that classifier doesn't catch.
const readySustainedFailureExit = 5 * time.Minute

// exitOnSustainedFailure wraps check so a failure sustained past window with
// no intervening success calls fatal (process exit in production). It wraps
// the RAW backend check — inside loadTolerantReadiness's cache — so it judges
// real backing probes, not cached verdicts. A cold pod that has never
// succeeded is NOT exempt: the boot-time bootstrap Ping already proved the
// catalog attach once, so five straight minutes of probe failure means
// restart-worthy either way.
//
// Once the window has passed, catalogDown is asked first; while it reports the
// catalog Postgres unreachable the failure is returned without calling fatal,
// and it is asked again on every later probe, so a catalog that comes back
// with readiness still failing exits on the next probe. It gets a ctx detached
// from the probe's: that ctx is often spent by now (a hung check waits out the
// probe timeout), and a ping on a spent ctx would always report the catalog
// down and disarm the backstop. A nil catalogDown never holds the exit.
func exitOnSustainedFailure(check func(context.Context) error, window time.Duration, fatal func(error), catalogDown func(context.Context) bool) func(context.Context) error {
	var (
		mu           sync.Mutex
		failingSince time.Time
	)
	return func(ctx context.Context) error {
		err := check(ctx)
		mu.Lock()
		defer mu.Unlock()
		if err == nil {
			failingSince = time.Time{}
			return nil
		}
		if failingSince.IsZero() {
			failingSince = time.Now()
			return err
		}
		if time.Since(failingSince) < window {
			return err
		}
		if catalogDown != nil && catalogDown(context.WithoutCancel(ctx)) {
			return err
		}
		fatal(err)
		return err
	}
}

// singleFlight runs at most one backing check at a time. A caller with no
// check in flight starts one; every caller, the starter included, waits for
// that check's result or its own ctx, whichever comes first. The check runs
// on a ctx detached from the starter's (other callers may be waiting on it)
// with its own timeout. On a blackholed catalog DuckDB ignores that timeout
// and the check holds a pooled connection until the catalog answers; without
// this each probe would take another connection and probes alone could drain
// the pool.
func singleFlight(check func(context.Context) error, timeout time.Duration) func(context.Context) error {
	type flight struct {
		done chan struct{}
		err  error // written before done closes
	}
	var (
		mu       sync.Mutex
		inflight *flight
	)
	return func(ctx context.Context) error {
		mu.Lock()
		f := inflight
		if f == nil {
			f = &flight{done: make(chan struct{})}
			inflight = f
			go func() {
				// A panicking check fails the probe: nothing above this
				// goroutine recovers, so it would end the process.
				defer func() {
					if r := recover(); r != nil {
						f.err = fmt.Errorf("readiness check panicked: %v", r)
					}
					mu.Lock()
					inflight = nil
					mu.Unlock()
					close(f.done)
				}()
				checkCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
				defer cancel()
				f.err = check(checkCtx)
			}()
		}
		mu.Unlock()

		select {
		case <-f.done:
			return f.err
		case <-ctx.Done():
			return fmt.Errorf("readiness check still running: %w", ctx.Err())
		}
	}
}

// pingCatalog reports whether the catalog Postgres is unreachable, with a
// direct pgx connect + ping bounded by catalogPingTimeout. It gates the
// sustained-NotReady exit (R15), so anything that is not a Postgres outage
// answers false and leaves the backstop armed: a file catalog, no DSN, a DSN
// pgx can't parse, or a server that answers with an error (see
// catalogAnswered).
func pingCatalog(ctx context.Context, dsn string) bool {
	if !pgdsn.Is(dsn) {
		return false
	}
	cfg, err := catalogPingConfig(dsn)
	if err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, catalogPingTimeout)
	defer cancel()
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return !catalogAnswered(err)
	}
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	if err := conn.Ping(ctx); err != nil {
		return !catalogAnswered(err)
	}
	return false
}

// catalogAnswered reports whether err is a Postgres error response, meaning
// the server is reachable and answering: a bad password, an unknown database
// or runtime parameter, too many connections. Treating those as "down" would
// hold the exit forever on a config or capacity problem and silently disarm
// the backstop. The exception is SQLSTATE class 57P (admin_shutdown,
// crash_shutdown, cannot_connect_now): the catalog is shutting down or not up
// yet, which is the outage case.
func catalogAnswered(err error) bool {
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) {
		return false
	}
	return !strings.HasPrefix(pgErr.Code, "57P")
}

// libpqOnlyOptions are libpq client options that pgx doesn't know and would
// otherwise send to the server as runtime parameters, which Postgres rejects
// ("unrecognized configuration parameter"). Dropping them keeps the ping a
// real connect + ping rather than a login the server refuses.
var libpqOnlyOptions = []string{"keepalives", "keepalives_idle", "keepalives_interval", "keepalives_count", "tcp_user_timeout"}

// catalogPingConfig parses the catalog DSN (URL or libpq keyword form) for
// pingCatalog, dropping libpq-only options.
func catalogPingConfig(dsn string) (*pgx.ConnConfig, error) {
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		return nil, err
	}
	for _, k := range libpqOnlyOptions {
		delete(cfg.RuntimeParams, k)
	}
	return cfg, nil
}

// loadTolerantReadiness wraps check so a burst of probes reuses one result within ttl,
// and a transient failure after a recent success stays Ready for graceWindow — breaking
// the saturated-pool → NotReady → load-shed → cascade loop. Sustained failure still fails.
func loadTolerantReadiness(check func(context.Context) error, ttl, graceWindow time.Duration) func(context.Context) error {
	var (
		mu      sync.Mutex
		lastRun time.Time
		lastErr error
		lastOK  time.Time
	)
	verdict := func(err error, ok time.Time) error {
		if err == nil || (!ok.IsZero() && time.Since(ok) < graceWindow) {
			return nil
		}
		return err
	}
	return func(ctx context.Context) error {
		mu.Lock()
		if !lastRun.IsZero() && time.Since(lastRun) < ttl {
			err, ok := lastErr, lastOK
			mu.Unlock()
			return verdict(err, ok)
		}
		mu.Unlock()

		err := check(ctx)

		mu.Lock()
		lastRun, lastErr = time.Now(), err
		if err == nil {
			lastOK = lastRun
		}
		ok := lastOK
		mu.Unlock()
		return verdict(err, ok)
	}
}

// ReadyHandler returns an HTTP handler reporting 200 when ready returns nil and
// 503 otherwise. Unlike a static liveness 200, this lets a cold or
// catalog-down pod be pulled from the Service before it serves errors (CHD-13).
// It answers within readyProbeTimeout even if ready ignores its ctx.
func ReadyHandler(ready func(context.Context) error) http.HandlerFunc {
	return readyHandler(ready, readyProbeTimeout)
}

// readyHandler is ReadyHandler with the timeout injectable. ready runs in its
// own goroutine and the handler selects on its own timer, so a check that
// ignores its ctx still yields a 503 on time; the goroutine ends when ready
// returns (singleFlight bounds how many backing checks that can be).
func readyHandler(ready func(context.Context) error, timeout time.Duration) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		res := make(chan error, 1)
		go func() { res <- ready(ctx) }()
		var err error
		select {
		case err = <-res:
		case <-ctx.Done():
			err = ctx.Err()
		}
		if err != nil {
			// Generic body on the public mux: ready() surfaces a catalog-attach error
			// that can name the catalog host/dbname/table — internal topology that
			// shouldn't leak to an unauthenticated probe (matches din). The failure
			// itself is observable via the probe status + catalog metrics.
			http.Error(w, "not ready", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}
}

// Ready runs the backend readiness check (nil = ready); it is the probe behind
// ReadyHandler. A nil check (e.g. a backend with no duck service to probe)
// reports ready.
func (a *App) Ready(ctx context.Context) error {
	if a.readyCheck == nil {
		return nil
	}
	return a.readyCheck(ctx)
}

// duckReadiness builds a readiness probe over the DuckLake service. It runs
// SELECT 1 FROM lake.signals LIMIT 0, which fails unless the catalog is reachable,
// the DuckLake/httpfs extensions are loaded, and the decoded table is present —
// exactly the cold-start conditions a static 200 hides.
func duckReadiness(svc *duck.Service) func(context.Context) error {
	return func(ctx context.Context) error {
		_, err := svc.DB().ExecContext(ctx, "SELECT 1 FROM lake.signals LIMIT 0")
		return err
	}
}
