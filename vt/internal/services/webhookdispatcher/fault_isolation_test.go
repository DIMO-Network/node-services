package webhookdispatcher

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/vt/internal/db/models"
	"github.com/DIMO-Network/node-services/vt/internal/services/webhooksender"
	"github.com/DIMO-Network/server-garage/pkg/richerrors"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
)

func webhookFailure() error {
	return richerrors.Error{Code: webhooksender.WebhookFailureCode, Err: errors.New("receiver down")}
}

// webhookUnreachable is a TRANSPORT-level failure (the host never responded) — the only
// class that trips the per-host circuit breaker (finding #4a).
func webhookUnreachable() error {
	return richerrors.Error{Code: webhooksender.WebhookFailureCode,
		Err: fmt.Errorf("%w: dial tcp: connection refused", webhooksender.ErrUnreachable)}
}

// TestDispatcher_HostCircuitBreakerFailsFast proves finding #3(e): once a
// host is UNREACHABLE enough, further sends to it are skipped instead of parking
// a worker on a doomed delivery.
func TestDispatcher_HostCircuitBreakerFailsFast(t *testing.T) {
	t.Parallel()
	sender := &fakeSender{err: webhookUnreachable()}
	d := New(Config{
		Workers:              0, // synchronous: Enqueue runs process inline
		QueueSize:            1,
		MaxFailureCount:      100,
		RetryAttempts:        0,
		HostBreakerThreshold: 3,
		BreakerCooldown:      time.Minute,
	}, sender, nil, nil, nil, zerolog.Nop())

	job := sampleJob()
	job.Trigger.TargetURI = "https://dead.example.com/hook"

	// First 3 sends hit the receiver and fail, tripping the host breaker.
	for i := 0; i < 3; i++ {
		require.NoError(t, d.Enqueue(t.Context(), job))
	}
	require.EqualValues(t, 3, sender.calls.Load())

	// The host circuit is now open: further jobs fail fast with no send.
	for i := 0; i < 5; i++ {
		require.NoError(t, d.Enqueue(t.Context(), job))
	}
	require.EqualValues(t, 3, sender.calls.Load(), "open host circuit must skip the send")
}

// TestDispatcher_TriggerGateTripsOnFailures proves finding #3(d): the live
// per-trigger gate the dispatcher updates trips after the threshold and closes
// again on a success, so ShouldAttemptWebhook can stop enqueueing in seconds.
func TestDispatcher_TriggerGateTripsOnFailures(t *testing.T) {
	t.Parallel()
	sender := &fakeSender{err: webhookFailure()}
	gate := NewBreaker(3, time.Minute, 100)
	d := New(Config{
		Workers:              0,
		QueueSize:            1,
		MaxFailureCount:      100,
		RetryAttempts:        0,
		HostBreakerThreshold: -1, // disable host breaker so every send lands
		BreakerCooldown:      time.Minute,
	}, sender, nil, nil, nil, zerolog.Nop()).WithTriggerBreaker(gate)

	job := sampleJob() // trigger ID "t-1"
	require.False(t, gate.Tripped(GateKey(sampleJob().Trigger)))

	for i := 0; i < 3; i++ {
		require.NoError(t, d.Enqueue(t.Context(), job))
	}
	require.True(t, gate.Tripped(GateKey(sampleJob().Trigger)), "trigger gate must trip after threshold failures")

	// A successful delivery closes the gate again.
	sender.err = nil
	require.NoError(t, d.Enqueue(t.Context(), job))
	require.False(t, gate.Tripped(GateKey(sampleJob().Trigger)), "a success must close the trigger gate")
}

// Calls that an open breaker keeps back were never sent, so they are no failed
// deliveries: they neither trip the webhook's gate nor count towards switching it
// off. A receiver that stays dead does both by the trials that fail.
func TestDispatcher_OnlySentCallsCountAsFailed(t *testing.T) {
	t.Parallel()
	now := time.Now()
	sender := &fakeSender{err: webhookUnreachable()}
	gate := NewBreaker(5, time.Hour, 100)
	repo := &failureRepo{failed: map[string]int{}}
	d := New(Config{QueueSize: 1, MaxFailureCount: 5, HostBreakerThreshold: 2, BreakerCooldown: time.Minute, FailureFlushInterval: -1},
		sender, nil, nil, repo, zerolog.Nop()).WithTriggerBreaker(gate)
	d.hostBreaker.now = func() time.Time { return now }
	for i := range 2 {
		require.NoError(t, d.Enqueue(t.Context(), sampleJob()))
		require.Equal(t, i+1, repo.failed["t-1"])
	}
	for i := range 3 {
		for range 10 {
			require.NoError(t, d.Enqueue(t.Context(), sampleJob()))
		}
		require.EqualValues(t, 2+i, sender.calls.Load())
		require.Equal(t, 2+i, repo.failed["t-1"])
		require.False(t, gate.Tripped(GateKey(sampleJob().Trigger)))
		now = now.Add(time.Minute)
	}
	require.NoError(t, d.Enqueue(t.Context(), sampleJob()))
	require.Equal(t, 5, repo.failed["t-1"])
	require.True(t, gate.Tripped(GateKey(sampleJob().Trigger)))
}

// TestDispatcher_HostBreakerIgnoresStatusFailures proves finding #4a: an HTTP-status
// failure (the host responded 4xx/5xx) must NOT trip the shared per-host circuit breaker,
// so a broken trigger cannot fast-fail a healthy sibling trigger pointing at the same host.
func TestDispatcher_HostBreakerIgnoresStatusFailures(t *testing.T) {
	t.Parallel()
	sender := &fakeSender{err: webhookFailure()} // host responded with an error status, not unreachable
	d := New(Config{
		Workers:              0,
		QueueSize:            1,
		MaxFailureCount:      100,
		RetryAttempts:        0,
		HostBreakerThreshold: 2, // would trip after 2 if status failures counted
		BreakerCooldown:      time.Minute,
	}, sender, nil, nil, nil, zerolog.Nop())

	job := sampleJob()
	job.Trigger.TargetURI = "https://up-but-erroring.example.com/hook"
	for i := 0; i < 6; i++ {
		require.NoError(t, d.Enqueue(t.Context(), job))
	}
	require.EqualValues(t, 6, sender.calls.Load(),
		"a status failure must not open the host breaker — every send still lands, so a sibling on the same host is never fast-failed")
}

// pathSender hangs up on one path and takes every other.
type pathSender struct{ bad string }

func (s pathSender) SendWebhookBody(_ context.Context, t *models.Trigger, _ []byte) error {
	if t.TargetURI == s.bad {
		return webhookUnreachable()
	}
	return nil
}

type failureRepo struct{ failed map[string]int }

func (r *failureRepo) ResetTriggerFailureCounts(context.Context, []*models.Trigger) error { return nil }
func (r *failureRepo) IncrementTriggerFailureCount(_ context.Context, t *models.Trigger, _ time.Time, _ error, _ int) error {
	r.failed[t.ID]++
	return nil
}

// Many developers' endpoints share a host. One that gives no answer says nothing
// about another on the same host.
func TestDispatcher_APathThatHangsDoesNotFailItsNeighbours(t *testing.T) {
	t.Parallel()
	bad := sampleJob()
	bad.Trigger = &models.Trigger{ID: "bad", TargetURI: "https://hooks.example.com/bad"}
	good := sampleJob()
	good.Trigger = &models.Trigger{ID: "good", TargetURI: "https://hooks.example.com/good"}
	repo := &failureRepo{failed: map[string]int{}}
	d := New(Config{QueueSize: 1, MaxFailureCount: 5, HostBreakerThreshold: 3, BreakerCooldown: time.Minute, FailureFlushInterval: -1},
		pathSender{bad: bad.Trigger.TargetURI}, nil, nil, repo, zerolog.Nop())
	for range 6 {
		require.NoError(t, d.Enqueue(t.Context(), bad))
	}
	require.NoError(t, d.Enqueue(t.Context(), good))
	require.Equal(t, map[string]int{"bad": 3}, repo.failed)
}
