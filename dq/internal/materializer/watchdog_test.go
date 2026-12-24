package materializer

import (
	"context"
	"database/sql"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/rs/zerolog"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func newTestWatchdog(timeout time.Duration, clock *fakeClock, fatals *int) *stallWatchdog {
	return &stallWatchdog{
		timeout: timeout,
		now:     clock.now,
		fatal:   func(string) { *fatals++ },
	}
}

func TestStallWatchdog_FiresOnceWhileBusy(t *testing.T) {
	registerMetrics()
	clock := &fakeClock{t: time.Unix(1_000_000, 0)}
	var fatals int
	w := newTestWatchdog(30*time.Minute, clock, &fatals)

	w.begin()
	clock.advance(29 * time.Minute)
	w.check()
	if fatals != 0 {
		t.Fatalf("fired before the timeout: %d", fatals)
	}
	clock.advance(2 * time.Minute)
	w.check()
	w.check()
	if fatals != 1 {
		t.Fatalf("fatal calls = %d, want exactly 1 past the timeout", fatals)
	}
}

func TestStallWatchdog_NeverWhileIdle(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_000_000, 0)}
	var fatals int
	w := newTestWatchdog(5*time.Minute, clock, &fatals)

	w.begin()
	w.end()
	clock.advance(24 * time.Hour)
	w.check()
	if fatals != 0 {
		t.Fatalf("idle watchdog fired %d times", fatals)
	}
}

func TestStallWatchdog_EndResets(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_000_000, 0)}
	var fatals int
	w := newTestWatchdog(10*time.Minute, clock, &fatals)

	w.begin()
	clock.advance(9 * time.Minute)
	w.end()
	w.begin() // a fresh pass: the clock restarts
	clock.advance(9 * time.Minute)
	w.check()
	if fatals != 0 {
		t.Fatalf("fired across a pass boundary: %d", fatals)
	}
}

func TestStallWatchdog_DisabledNeverFires(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_000_000, 0)}
	var fatals int
	w := newTestWatchdog(0, clock, &fatals)
	w.begin()
	clock.advance(100 * time.Hour)
	w.check()
	if fatals != 0 {
		t.Fatalf("disabled watchdog fired")
	}
}

func TestStallWatchdog_HeartbeatGauge(t *testing.T) {
	registerMetrics()
	clock := &fakeClock{t: time.Unix(2_000_000, 0)}
	var fatals int
	w := newTestWatchdog(0, clock, &fatals)

	w.begin()
	if got := testutil.ToFloat64(loopHeartbeat); got != 2_000_000 {
		t.Fatalf("begin heartbeat = %v, want 2000000", got)
	}
	clock.advance(time.Minute)
	w.end()
	if got := testutil.ToFloat64(loopHeartbeat); got != 2_000_060 {
		t.Fatalf("end heartbeat = %v, want 2000060", got)
	}
}

// A pass blocked in a call that ignores ctx (a blackholed catalog) must trip
// the watchdog from Runner.Run.
func TestRunnerRun_StalledPassTripsWatchdog(t *testing.T) {
	r := New(Config{PollInterval: time.Hour, StallTimeout: 100 * time.Millisecond}, zerolog.Nop())
	db, err := sql.Open("duckdb", "") // without a lake: what reads one at the start fails, and Run goes on
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close() //nolint:errcheck
	r.lake = &DuckLakeMaterializer{db: db, dailyMode: DailyRollupOff}
	block := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fired := make(chan string, 4)
	r.stallFatal = func(reason string) {
		fired <- reason
		cancel()
		close(block)
	}
	r.runPass = func(ctx context.Context) (int, error) {
		<-block
		return 0, ctx.Err()
	}

	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()

	select {
	case <-fired:
	case <-time.After(5 * time.Second):
		t.Fatal("watchdog did not fire for a pass blocked past StallTimeout")
	}
	select {
	case err := <-done:
		_ = err
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return")
	}
}
