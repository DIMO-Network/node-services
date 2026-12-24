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
		send := func(car string) {
			j := sampleJob()
			j.Trigger = &models.Trigger{ID: "t", OwnerDid: "o", CooldownPeriod: cooldown}
			j.VehicleDID = car
			require.NoError(t, d.Enqueue(t.Context(), j))
		}
		for range 3 {
			send("a")
			send("b")
		}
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
