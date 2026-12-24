package webhookdispatcher

import (
	"context"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/vt/internal/db/models"
	vtnats "github.com/DIMO-Network/node-services/vt/internal/nats"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
)

func ownedJob(owner string) Job {
	j := sampleJob()
	j.Trigger = &models.Trigger{ID: owner, OwnerDid: owner, Status: "enabled"}
	return j
}

// slowFor keeps the workers of one owner until released.
type slowFor struct {
	owner   string
	release chan struct{}
	sent    chan string
}

func (s *slowFor) SendWebhookBody(_ context.Context, t *models.Trigger, _ []byte) error {
	if t.OwnerDid == s.owner {
		<-s.release
	}
	s.sent <- t.OwnerDid
	return nil
}

// One owner's receiver hangs, with more calls than the queue takes. Another
// owner's webhook is taken and sent at once.
func TestDispatcher_ASlowReceiverHoldsUpItsOwnerOnly(t *testing.T) {
	t.Parallel()
	sender := &slowFor{owner: "slow", release: make(chan struct{}), sent: make(chan string, 100)}
	d := New(Config{Workers: 4, QueueSize: 16, MaxFailureCount: 5}, sender, nil, nil, nil, zerolog.Nop())
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { _ = d.Run(ctx); close(done) }()

	taken := 0
	require.Eventually(t, func() bool {
		err := d.Enqueue(t.Context(), ownedJob("slow"))
		if err == nil {
			taken++
			return false
		}
		require.ErrorIs(t, err, vtnats.ErrUpstream, "its messages may not fill the consumer")
		return d.queue.len() == 16
	}, 5*time.Second, time.Millisecond)
	require.Equal(t, 20, taken, "an owner alone has all 4 workers and all 16 places")

	for _, other := range []string{"b", "c"} {
		require.NoError(t, d.Enqueue(t.Context(), ownedJob(other)))
		select {
		case owner := <-sender.sent:
			require.Equal(t, other, owner)
		case <-time.After(5 * time.Second):
			t.Fatal("held up by the other owner's receiver")
		}
	}

	close(sender.release)
	cancel()
	<-done
	require.Len(t, sender.sent, taken, "all that was taken is sent, at the stop too")
	require.Empty(t, d.queue.owners)
	require.Zero(t, d.queue.running)
}

func admitAll(Job) admission { return admitted }

func TestFairQueue_OwnersTakeTurns(t *testing.T) {
	t.Parallel()
	q := newFairQueue(100, 100, admitAll)
	for _, owner := range []string{"a", "a", "a", "b", "b", "c"} {
		require.True(t, q.put(ownedJob(owner)))
	}
	var got string
	for range 6 {
		j, ok := q.take()
		require.True(t, ok)
		got += j.Trigger.OwnerDid
	}
	require.Equal(t, "abcaba", got)
	q.close()
	_, ok := q.take()
	require.False(t, ok)
}

// An owner alone has as many calls under way as were asked for, whatever the number.
// Owners whose calls never end leave the last worker to one without a call.
func TestFairQueue_Shares(t *testing.T) {
	t.Parallel()
	hang := func(q *fairQueue, owner string) (running int) {
		for range 200 {
			q.put(ownedJob(owner))
		}
		for q.running < q.workers {
			if _, ok := q.nextLocked(); !ok {
				break
			}
			running++
		}
		return running
	}
	for n := 1; n <= 100; n++ {
		require.Equal(t, n, hang(newFairQueue(1000, n, admitAll), "alone"), n)
	}
	q := newFairQueue(1000, 32, admitAll)
	var got []int
	for _, owner := range []string{"a", "b", "c", "d"} {
		got = append(got, hang(q, owner))
	}
	require.Equal(t, []int{32, 8, 1, 1}, got)
	q.done("b")
	require.Equal(t, 1, hang(q, "e"), "the next owner is before those with a call")

	// Places: as many as were asked for, for one alone, and some for the next.
	q = newFairQueue(12, 1, admitAll)
	places := func(owner string) (n int) {
		for q.put(ownedJob(owner)) {
			n++
		}
		return n
	}
	require.Equal(t, []int{12, 3, 1}, []int{places("a"), places("b"), places("c")})
}
