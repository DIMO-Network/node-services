package webhookdispatcher

import (
	"context"
	"maps"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/vt/internal/db/models"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
)

const hook = "https://app.example.com/hook"

// endpoints answers for every URL, after takes, and hangs up where down says so.
// It is the repo of the failures too.
type endpoints struct {
	takes time.Duration
	hang  chan struct{} // if set, a call to hook lasts until it is closed
	hours atomic.Int64  // that have passed for the breaker

	mu            sync.Mutex
	down          func(*models.Trigger) error // nil: all are well
	running, most int                         // calls at once to hook
	sent, failed  map[string]int              // by webhook
}

func (e *endpoints) SendWebhookBody(_ context.Context, t *models.Trigger, _ []byte) error {
	e.mu.Lock()
	if t.TargetURI == hook {
		e.running++
		e.most = max(e.most, e.running)
	}
	var err error
	if e.down != nil {
		err = e.down(t)
	}
	takes, hang := e.takes, e.hang
	e.mu.Unlock()
	time.Sleep(takes)
	if hang != nil && t.TargetURI == hook {
		<-hang
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if t.TargetURI == hook {
		e.running--
	}
	if err == nil {
		e.sent[t.ID]++
	}
	return err
}

func (e *endpoints) ResetTriggerFailureCounts(context.Context, []*models.Trigger) error { return nil }
func (e *endpoints) IncrementTriggerFailureCount(_ context.Context, t *models.Trigger, _ time.Time, _ error, _ int) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.failed[t.ID]++
	return nil
}

func (e *endpoints) set(takes time.Duration, down func(*models.Trigger) error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.takes, e.down, e.most = takes, down, 0
	e.sent, e.failed = map[string]int{}, map[string]int{}
}

func (e *endpoints) seen() (sent, failed map[string]int, most int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return maps.Clone(e.sent), maps.Clone(e.failed), e.most
}

func allDown(*models.Trigger) error { return webhookUnreachable() }

// startBreaking runs a dispatcher, and returns what stops it as a shutdown does.
func startBreaking(t *testing.T, e *endpoints) (*Dispatcher, func()) {
	t.Helper()
	d := New(Config{Workers: 32, QueueSize: 100, MaxFailureCount: 5, RetryAttempts: 2, RetryInitialDelay: time.Millisecond,
		BreakerCooldown: time.Hour, FailureFlushInterval: -1}, e, nil, nil, e, zerolog.Nop())
	d.hostBreaker.now = func() time.Time { return time.Now().Add(time.Duration(e.hours.Load()) * time.Hour) }
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = d.Run(ctx) }()
	stop := sync.OnceFunc(func() { cancel(); <-done })
	t.Cleanup(stop)
	return d, stop
}

func call(t *testing.T, d *Dispatcher, owner, id, url string, times int) {
	t.Helper()
	for range times {
		j := sampleJob()
		j.Trigger = &models.Trigger{ID: id, OwnerDid: owner, TargetURI: url}
		require.NoError(t, d.Enqueue(t.Context(), j))
	}
}

// outage is two deliveries that fail, which open the breaker, and the end of its
// cooldown.
func outage(t *testing.T, d *Dispatcher, e *endpoints) {
	t.Helper()
	e.set(0, allDown)
	call(t, d, "a", "first", hook, 2)
	require.Eventually(t, func() bool { _, failed, _ := e.seen(); return failed["first"] == 2 }, 10*time.Second, time.Millisecond)
	e.hours.Add(2)
}

// An endpoint that is well again gets every call, however many come at once, and
// none counts as failed.
func TestDispatcher_EveryCallAfterAnOutageIsSent(t *testing.T) {
	t.Parallel()
	e := &endpoints{}
	d, _ := startBreaking(t, e)
	outage(t, d, e)
	e.set(300*time.Millisecond, nil)
	call(t, d, "a", "first", hook, 1)
	call(t, d, "a", "second", hook, 20)
	require.Eventually(t, func() bool { sent, failed, _ := e.seen(); return sent["first"]+sent["second"]+failed["second"] == 21 }, 10*time.Second, time.Millisecond)
	sent, failed, _ := e.seen()
	require.Equal(t, map[string]int{"first": 1, "second": 20}, sent)
	require.Empty(t, failed)
}

// One that still hangs gets one call after the cooldown, and holds up none of its
// owner's other webhooks. Only what was sent counts as failed.
func TestDispatcher_AHangingEndpointIsTriedWithOneCall(t *testing.T) {
	t.Parallel()
	e := &endpoints{}
	d, _ := startBreaking(t, e)
	outage(t, d, e)
	e.hang = make(chan struct{})
	e.set(0, func(t *models.Trigger) error {
		if t.TargetURI == hook {
			return webhookUnreachable()
		}
		return nil
	})
	call(t, d, "a", "first", hook, 60)
	call(t, d, "a", "well", "https://app.example.com/well", 20)
	require.Eventually(t, func() bool { sent, _, _ := e.seen(); return sent["well"] == 20 }, 10*time.Second, time.Millisecond)
	require.Equal(t, 59, d.QueueDepth())
	close(e.hang)
	require.Eventually(t, func() bool { _, failed, _ := e.seen(); return failed["first"] > 0 && d.QueueDepth() == 0 }, 10*time.Second, time.Millisecond)
	_, failed, most := e.seen()
	require.Equal(t, 1, most)
	require.Equal(t, map[string]int{"first": 1}, failed)
}

// What one owner's calls met says nothing about another's to the same URL.
func TestDispatcher_AnotherOwnersOutageIsNotMine(t *testing.T) {
	t.Parallel()
	e := &endpoints{}
	d, _ := startBreaking(t, e)
	e.set(0, func(t *models.Trigger) error {
		if t.OwnerDid == "a" {
			return webhookUnreachable()
		}
		return nil
	})
	call(t, d, "a", "first", hook, 2)
	require.Eventually(t, func() bool { _, failed, _ := e.seen(); return failed["first"] == 2 }, 10*time.Second, time.Millisecond)
	call(t, d, "b", "theirs", hook, 5)
	require.Eventually(t, func() bool { sent, failed, _ := e.seen(); return sent["theirs"]+failed["theirs"] == 5 }, 10*time.Second, time.Millisecond)
	sent, failed, _ := e.seen()
	require.Equal(t, 5, sent["theirs"])
	require.Equal(t, map[string]int{"first": 2}, failed)
}

// Any answer says that the endpoint is there again, a refusal too: the breaker is for
// one that gives none.
func TestDispatcher_AnAnswerEndsTheOutage(t *testing.T) {
	t.Parallel()
	e := &endpoints{}
	d, _ := startBreaking(t, e)
	outage(t, d, e)
	e.set(50*time.Millisecond, func(*models.Trigger) error { return webhookFailure() })
	call(t, d, "a", "first", hook, 1)
	call(t, d, "a", "second", hook, 20)
	require.Eventually(t, func() bool { _, failed, _ := e.seen(); return failed["second"] == 20 }, 10*time.Second, time.Millisecond)
	_, _, most := e.seen()
	require.Greater(t, most, 1, "one after the other, as if each were a trial")
}

// The trial may turn out to be a call that isn't to be sent any more. The next is one
// then.
func TestDispatcher_ATrialThatIsWithdrawnLetsTheNextOneTry(t *testing.T) {
	t.Parallel()
	e := &endpoints{}
	d, _ := startBreaking(t, e)
	outage(t, d, e)
	e.set(20*time.Millisecond, nil)
	j := sampleJob()
	j.Trigger = &models.Trigger{ID: "gone", OwnerDid: "a", TargetURI: hook}
	j.Recheck = func(context.Context) (*models.Trigger, error) { time.Sleep(50 * time.Millisecond); return nil, nil }
	j.queued = time.Now().Add(-time.Minute)
	require.True(t, d.queue.put(j))
	call(t, d, "a", "second", hook, 20)
	require.Eventually(t, func() bool { sent, _, _ := e.seen(); return sent["second"] == 20 }, 10*time.Second, time.Millisecond)
	sent, failed, _ := e.seen()
	require.Zero(t, sent["gone"])
	require.Empty(t, failed)
}

// A webhook that has moved to another URL meanwhile is called there.
func TestDispatcher_ACallWhoseWebhookMovedIsSent(t *testing.T) {
	t.Parallel()
	e := &endpoints{}
	d, _ := startBreaking(t, e)
	outage(t, d, e)
	e.hours.Add(-2)
	e.set(0, nil)
	moved := &models.Trigger{ID: "moved", OwnerDid: "a", TargetURI: "https://app.example.com/new"}
	j := sampleJob()
	j.Trigger = &models.Trigger{ID: "moved", OwnerDid: "a", TargetURI: hook}
	j.Recheck = func(context.Context) (*models.Trigger, error) { return moved, nil }
	j.queued = time.Now().Add(-time.Minute)
	require.True(t, d.queue.put(j))
	require.Eventually(t, func() bool { sent, _, _ := e.seen(); return sent["moved"] == 1 }, 10*time.Second, time.Millisecond)
}

// A shutdown during the trial sends what waits for it, and what starts afterwards
// knows of no outage.
func TestDispatcher_ARestartDuringTheTrialLosesNothing(t *testing.T) {
	t.Parallel()
	e := &endpoints{}
	d, stop := startBreaking(t, e)
	outage(t, d, e)
	e.set(200*time.Millisecond, nil)
	call(t, d, "a", "second", hook, 20)
	require.Eventually(t, func() bool { e.mu.Lock(); defer e.mu.Unlock(); return e.running == 1 }, 10*time.Second, time.Millisecond)
	stop()
	sent, failed, _ := e.seen()
	require.Equal(t, 20, sent["second"])
	require.Empty(t, failed)

	e.set(200*time.Millisecond, nil)
	d, _ = startBreaking(t, e)
	call(t, d, "a", "second", hook, 20)
	require.Eventually(t, func() bool { sent, _, _ := e.seen(); return sent["second"] == 20 }, 10*time.Second, time.Millisecond)
	_, _, most := e.seen()
	require.Greater(t, most, 1)
}
