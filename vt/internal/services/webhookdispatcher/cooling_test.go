package webhookdispatcher

import (
	"context"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/vt/internal/db/models"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
)

// Readings that come while a call is under way make no more calls for a webhook
// with a cooldown. A webhook without one gets them all.
func TestDispatcher_NoSecondCallWhileTheCooldownIsAboutToBegin(t *testing.T) {
	t.Parallel()
	for cooldown, want := range map[int]int{60: 2, 0: 6} {
		sender := &slowFor{owner: "o", release: make(chan struct{}), sent: make(chan string, 10)}
		d := New(Config{Workers: 4, QueueSize: 16, MaxFailureCount: 5}, sender, nil, nil, nil, zerolog.Nop())
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { _ = d.Run(ctx); close(done) }()
		cooling := 0
		send := func(car string) {
			j := sampleJob()
			j.Trigger = &models.Trigger{ID: "t", OwnerDid: "o", CooldownPeriod: cooldown}
			j.VehicleDID = car
			// Which it says, for who asks whether there was a call.
			if err := d.Enqueue(t.Context(), j); err != nil {
				require.ErrorIs(t, err, ErrCooling)
				cooling++
			}
		}
		for range 3 {
			send("a")
			send("b")
		}
		require.Equal(t, 6-want, cooling)
		close(sender.release)
		require.Eventually(t, func() bool { return len(sender.sent) == want }, 5*time.Second, time.Millisecond)

		// The call is over, and the cooldown is the evaluator's to look at now.
		require.Eventually(t, func() bool { d.coolingMu.Lock(); defer d.coolingMu.Unlock(); return len(d.cooling) == 0 }, 5*time.Second, time.Millisecond)
		send("a")
		cancel()
		<-done
		require.Len(t, sender.sent, want+1)
	}
}

// A reading that finds no place leaves nothing behind that would keep later ones of
// the vehicle from being sent.
func TestDispatcher_NoPlaceStartsNoCooldown(t *testing.T) {
	t.Parallel()
	d := New(Config{Workers: 1, QueueSize: 1, MaxFailureCount: 5}, &fakeSender{}, nil, nil, nil, zerolog.Nop())
	job := func(car string) Job {
		j := sampleJob()
		j.Trigger = &models.Trigger{ID: "t", OwnerDid: "o", CooldownPeriod: 60}
		j.VehicleDID = car
		return j
	}
	require.NoError(t, d.Enqueue(t.Context(), job("a")))
	require.ErrorIs(t, d.Enqueue(t.Context(), job("b")), ErrQueueFull)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { _ = d.Run(ctx); close(done) }()
	require.Eventually(t, func() bool { return d.queue.len() == 0 }, 5*time.Second, time.Millisecond)
	require.NoError(t, d.Enqueue(t.Context(), job("b")))
	cancel()
	<-done
	require.EqualValues(t, 2, d.sender.(*fakeSender).calls.Load())
}

// Failures that only the database knows of, from before a restart, are forgotten
// after a good call too.
func TestDispatcher_ASuccessClearsFailuresFromBefore(t *testing.T) {
	t.Parallel()
	repo := &fakeFailureRepo{}
	d := New(Config{MaxFailureCount: 5, FailureFlushInterval: -1}, &fakeSender{}, nil, nil, repo, zerolog.Nop()).WithTriggerBreaker(NewBreaker(5, time.Minute, 10))
	for failures, resets := range []int{0, 1} {
		j := sampleJob()
		j.Trigger = &models.Trigger{ID: "t", FailureCount: failures}
		require.NoError(t, d.Enqueue(t.Context(), j))
		require.Equal(t, resets, repo.resets)
	}
}
