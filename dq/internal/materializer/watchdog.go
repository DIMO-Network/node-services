package materializer

import (
	"context"
	"sync"
	"time"
)

// stallWatchdog exits the process when one materializer loop iteration (the
// pass plus flush, prune, raw-types, erase and daily refresh) runs longer than
// timeout. A ctx deadline cannot do this job: DuckDB calls into the postgres
// catalog ignore ctx (a blackholed catalog, a row-lock wait, a half-open TCP
// connection), so a wedged pass never returns. Exiting is the same
// restart-to-recover as the poison and failure-window exits and is safe for
// the same reason: the cursor and the inserts commit atomically and the
// intermediate windows are idempotent.
type stallWatchdog struct {
	// timeout is the longest one iteration may run; <= 0 disables the exit
	// (the heartbeat gauge is still maintained).
	timeout time.Duration
	// now and fatal are injectable so tests can drive a fake clock and observe
	// the exit instead of dying (the poisonRecovery.fatal seam).
	now   func() time.Time
	fatal func(reason string)

	mu    sync.Mutex
	busy  bool
	begun time.Time
	fired bool
}

// maxStallCheckInterval is how often run polls for a stall.
const maxStallCheckInterval = 30 * time.Second

// begin marks an iteration started and stamps the heartbeat gauge.
func (w *stallWatchdog) begin() {
	now := w.now()
	w.mu.Lock()
	w.busy, w.begun, w.fired = true, now, false
	w.mu.Unlock()
	loopHeartbeat.Set(float64(now.Unix()))
}

// end marks the iteration finished (the loop is idle, waiting on its ticker)
// and stamps the heartbeat gauge.
func (w *stallWatchdog) end() {
	now := w.now()
	w.mu.Lock()
	w.busy, w.fired = false, false
	w.mu.Unlock()
	loopHeartbeat.Set(float64(now.Unix()))
}

// check calls fatal, once per iteration, when the current iteration has been
// busy for longer than timeout.
func (w *stallWatchdog) check() {
	if w.timeout <= 0 {
		return
	}
	w.mu.Lock()
	stalled := w.busy && !w.fired && w.now().Sub(w.begun) > w.timeout
	if stalled {
		w.fired = true
	}
	w.mu.Unlock()
	if stalled {
		w.fatal("materializer pass exceeded MATERIALIZER_STALL_TIMEOUT; exiting to restart")
	}
}

// run polls check until ctx is canceled. A no-op when the watchdog is disabled.
func (w *stallWatchdog) run(ctx context.Context) {
	if w.timeout <= 0 {
		return
	}
	interval := min(maxStallCheckInterval, w.timeout/4)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			w.check()
		}
	}
}
