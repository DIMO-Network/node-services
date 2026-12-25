package webhookdispatcher

import (
	"context"
	"fmt"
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
	q.done(ownedJob("b"))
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

func jobTo(owner, url, id string) Job {
	j := ownedJob(owner)
	j.Trigger.TargetURI, j.VehicleDID = url, id
	return j
}

// The calls to one receiver stay in order, and its owner's others don't wait for them
// all.
func TestFairQueue_ReceiversTakeTurns(t *testing.T) {
	t.Parallel()
	q := newFairQueue(100, 100, admitAll)
	for _, id := range []string{"x1", "x2", "x3", "y1", "y2", "z1"} {
		require.True(t, q.put(jobTo("a", id[:1], id)))
	}
	require.True(t, q.put(jobTo("b", "x", "b1")))
	var got []string
	for range 7 {
		j, ok := q.take()
		require.True(t, ok)
		got = append(got, j.VehicleDID)
	}
	require.Equal(t, []string{"x1", "b1", "y1", "z1", "x2", "y2", "x3"}, got)
}

// However many calls wait for trials, and whatever their order, each receiver is looked
// at once until its trial ends, and then its calls go in the order they came.
func TestFairQueue_LooksOnceAtAReceiverThatIsTried(t *testing.T) {
	t.Parallel()
	for _, urls := range []int{1, 2, 10, 1000} {
		looks, trying := 0, map[string]bool{}
		q := newFairQueue(10000, 32, func(j Job) admission {
			looks++
			switch over, tried := trying[j.Trigger.TargetURI]; {
			case j.Trigger.OwnerDid != "a" || over:
				return admitted
			case tried:
				return later
			}
			trying[j.Trigger.TargetURI] = false
			return trial
		})
		q.workers = 3 * urls // so that all are tried at once
		for i := range 4096 {
			require.True(t, q.put(jobTo("a", fmt.Sprint(i%urls), fmt.Sprint(i))))
		}
		var trials []Job
		for {
			j, ok := q.nextLocked()
			if !ok {
				break
			}
			require.Equal(t, trial, j.admission)
			trials = append(trials, j)
		}
		require.Len(t, trials, urls)
		require.Equal(t, 2*urls, looks, "the trial, and the next call")

		looks = 0
		for range 1000 {
			require.True(t, q.put(jobTo("b", "x", "")))
			j, ok := q.nextLocked()
			require.True(t, ok)
			require.Equal(t, "b", j.Trigger.OwnerDid)
			q.done(j)
			require.True(t, q.put(jobTo("a", "0", "last")))
			_, ok = q.nextLocked()
			require.False(t, ok)
		}
		require.Equal(t, 1000, looks, "only for b")

		looks = 0
		trying["0"] = true
		q.done(trials[0])
		waiting := (4096-1)/urls + 1000
		for i := range waiting {
			j, ok := q.nextLocked()
			require.True(t, ok)
			require.Equal(t, "0", j.Trigger.TargetURI)
			if want := (i + 1) * urls; want < 4096 {
				require.Equal(t, fmt.Sprint(want), j.VehicleDID)
			}
			q.done(j)
		}
		_, ok := q.nextLocked()
		require.False(t, ok, "the others are still being tried")
		require.Equal(t, waiting, looks)
	}
}
