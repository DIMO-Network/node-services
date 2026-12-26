package mirror

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// queue has reads wait for room, and notes which of them have it, in the order in
// which they woke.
type queue struct {
	*limits
	t    *testing.T
	mu   sync.Mutex
	woke []string
}

func (q *queue) reads(client string, need room) {
	go func() {
		s := q.share(client)
		if s.take(context.Background(), need) == nil {
			q.mu.Lock()
			defer q.mu.Unlock()
			q.woke = append(q.woke, client)
		}
	}()
	synctest.Wait()
}

// woken returns who woke since the last call.
func (q *queue) woken() []string {
	synctest.Wait()
	q.mu.Lock()
	defer q.mu.Unlock()
	woke := q.woke
	q.woke = nil
	return woke
}

func fullOfPlaces(t *testing.T) *queue {
	t.Helper()
	q := &queue{limits: newLimits(), t: t}
	for i := range maxReplays {
		require.Nil(t, q.ask(fmt.Sprint("holder ", i/2), room{places: 1}))
	}
	return q
}

// With forty clients that ask all the time, most of what waking everybody does is to
// put them back to sleep. A place that is given back wakes one read, the first that
// can have it.
func TestAPlaceWakesOneRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := fullOfPlaces(t)
		q.reads("holder 0", room{places: 1})
		for i := range 40 {
			q.reads(fmt.Sprint(i), room{places: 1})
		}
		assert.Empty(t, q.woken())
		q.give("holder 1", room{places: 1})
		assert.Equal(t, []string{"0"}, q.woken(), "the first in the queue has its two places already")
		assert.Len(t, q.waiting, 40)
		q.give("0", room{places: 1})
		assert.Equal(t, []string{"1"}, q.woken())
		q.give("holder 0", room{places: 1})
		assert.Equal(t, []string{"holder 0"}, q.woken())
		time.Sleep(maxWait)
		assert.Empty(t, q.woken())
		assert.Empty(t, q.waiting)
		assert.Equal(t, maxReplays, q.taken.places)
	})
}

// Bytes can be enough for several reads, or for one further back.
func TestBytesWakeWhoeverTheyAreEnoughFor(t *testing.T) {
	const mib = 1 << 20
	synctest.Test(t, func(t *testing.T) {
		q := &queue{limits: newLimits(), t: t}
		require.Nil(t, q.ask("a", room{bytes: 32 * mib}))
		require.Nil(t, q.ask("b", room{bytes: 32 * mib}))
		q.reads("c", room{bytes: 10 * mib})
		q.reads("d", room{bytes: 5 * mib})
		q.reads("a", room{bytes: 1})
		q.reads("e", room{bytes: 5 * mib})
		q.give("b", room{bytes: 4 * mib})
		assert.Empty(t, q.woken())
		q.give("b", room{bytes: 6 * mib})
		assert.Equal(t, []string{"c"}, q.woken())
		q.give("b", room{bytes: 10 * mib})
		assert.ElementsMatch(t, []string{"d", "e"}, q.woken())
		q.give("a", room{bytes: 1})
		assert.Equal(t, []string{"a"}, q.woken())
	})
}

// A read that is given its place when its time is up has it. If it took no notice
// the place would be nobody's, and nobody would be told.
func TestAPlaceGivenAtTheLastMomentIsNotLost(t *testing.T) {
	for range 100 { // select takes either of two that are ready
		q := fullOfPlaces(t)
		s := q.share("late")
		s.patience = 0
		w := q.ask("late", room{places: 1})
		require.NotNil(t, w)
		q.give("holder 0", room{places: 1})
		require.True(t, s.wait(context.Background(), w))
	}

	// One that gave up is not in the queue any more, and the next one gets the place.
	synctest.Test(t, func(t *testing.T) {
		q := fullOfPlaces(t)
		q.reads("first", room{places: 1})
		time.Sleep(maxWait / 2)
		q.reads("second", room{places: 1})
		time.Sleep(maxWait * 3 / 4)
		q.give("holder 0", room{places: 1})
		assert.Equal(t, []string{"second"}, q.woken())
		assert.Empty(t, q.waiting)
	})
}
