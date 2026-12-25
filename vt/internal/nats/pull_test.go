package nats

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/vt/internal/config"
	natsserver "github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go/jetstream"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// pullFixture is a NATS server in this process with a stream, a consumer of
// five deliveries and, once made, a dead-letter stream.
type pullFixture struct {
	client *Client
	cons   jetstream.Consumer
}

func newPullFixture(t *testing.T, maxAckPending int) *pullFixture {
	t.Helper()
	srv, err := natsserver.NewServer(&natsserver.Options{Host: "127.0.0.1", Port: -1, JetStream: true, StoreDir: t.TempDir(), NoLog: true, NoSigs: true})
	require.NoError(t, err)
	srv.Start()
	t.Cleanup(func() { srv.Shutdown(); srv.WaitForShutdown() })
	require.True(t, srv.ReadyForConnections(10*time.Second))
	client, err := Connect(t.Context(), config.NATSSettings{URL: srv.ClientURL(), DLQStream: "DLQ", DLQSubject: "dlq.>", MaxDeliver: 5, FetchBatch: 10}, zerolog.Nop())
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	_, err = client.JS.CreateStream(t.Context(), jetstream.StreamConfig{Name: "SIG", Subjects: []string{"sig.>"}})
	require.NoError(t, err)
	cons, err := client.EnsureConsumer(t.Context(), ConsumerSpec{
		Stream: "SIG", Durable: "c", FilterSubjects: []string{"sig.>"}, DeliverPolicy: jetstream.DeliverAllPolicy,
		MaxDeliver: 5, AckWait: 5 * time.Second, MaxAckPending: maxAckPending,
		// Flat, so each redelivery comes after the delay asked for.
		BackOff: []time.Duration{5 * time.Second},
	})
	require.NoError(t, err)
	return &pullFixture{client: client, cons: cons}
}

func (f *pullFixture) makeDLQ(t *testing.T) {
	t.Helper()
	_, err := f.client.JS.CreateStream(t.Context(), jetstream.StreamConfig{Name: "DLQ", Subjects: []string{"dlq.>"}})
	require.NoError(t, err)
}

// dead returns the dead-lettered messages' reasons.
func (f *pullFixture) dead(t *testing.T) []string {
	t.Helper()
	s, err := f.client.JS.Stream(t.Context(), "DLQ")
	if err != nil {
		return nil
	}
	info, err := s.Info(t.Context())
	require.NoError(t, err)
	var out []string
	for seq := info.State.FirstSeq; info.State.Msgs > 0 && seq <= info.State.LastSeq; seq++ {
		m, err := s.GetMsg(t.Context(), seq)
		require.NoError(t, err)
		out = append(out, m.Header.Get("X-Failure-Reason"))
	}
	return out
}

func (f *pullFixture) waiting(t *testing.T) int {
	t.Helper()
	info, err := f.cons.Info(t.Context())
	require.NoError(t, err)
	return info.NumAckPending + int(info.NumPending)
}

func (f *pullFixture) publish(t *testing.T, vehicle string) {
	t.Helper()
	_, err := f.client.JS.Publish(t.Context(), "sig.speed", fmt.Appendf(nil, `{"subject":%q}`, vehicle))
	require.NoError(t, err)
}

func setNakDelay(t *testing.T, d time.Duration) {
	t.Helper()
	old := BackpressureNakDelay
	BackpressureNakDelay = d
	t.Cleanup(func() { BackpressureNakDelay = old })
}

func (f *pullFixture) run(t *testing.T, handler PayloadHandler) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = f.client.PullLoop(ctx, f.cons, 4, handler)
	}()
	t.Cleanup(func() { cancel(); <-done })
}

// A message that never gets an answer is delivered MaxDeliver times, with the
// delay between, and then is in the dead-letter stream once.
func TestPullLoop_FailingMessageEndsInTheDLQ(t *testing.T) {
	setNakDelay(t, 100*time.Millisecond)
	for name, final := range map[string]error{"upstream": ErrUpstream, "queue full": ErrBackpressure, "other": errors.New("bad")} {
		t.Run(name, func(t *testing.T) {
			f := newPullFixture(t, 100)
			f.makeDLQ(t)
			var got atomic.Int32
			started := time.Now()
			f.run(t, func(context.Context, []byte) error { got.Add(1); return fmt.Errorf("no answer: %w", final) })
			f.publish(t, "did:dimo:v")
			require.Eventually(t, func() bool { return len(f.dead(t)) == 1 }, 15*time.Second, 20*time.Millisecond)
			took := time.Since(started)
			if errors.Is(final, ErrBackpressure) {
				assert.GreaterOrEqual(t, took, 400*time.Millisecond, "four delays")
			}
			require.Eventually(t, func() bool { return f.waiting(t) == 0 }, 5*time.Second, 20*time.Millisecond)
			time.Sleep(300 * time.Millisecond)
			assert.Equal(t, int32(5), got.Load())
			assert.Len(t, f.dead(t), 1)
		})
	}
}

// The server stretches the delay by the consumer's ladder: less AckWait, plus
// the rung of the delivery.
func TestPullLoop_RedeliveriesBackOff(t *testing.T) {
	setNakDelay(t, 100*time.Millisecond)
	f := newPullFixture(t, 100)
	f.makeDLQ(t)
	cons, err := f.client.EnsureConsumer(t.Context(), ConsumerSpec{
		Stream: "SIG", Durable: "ladder", FilterSubjects: []string{"sig.>"}, MaxDeliver: 5, AckWait: 400 * time.Millisecond, MaxAckPending: 100,
	})
	require.NoError(t, err)
	f.cons = cons
	at := make(chan time.Time, 10)
	f.run(t, func(context.Context, []byte) error { at <- time.Now(); return ErrUpstream })
	f.publish(t, "did:dimo:v")
	last := <-at
	for n, ms := range []int{100, 500, 1300, 2900} {
		now := <-at
		assert.InDelta(t, float64(ms)/1000, now.Sub(last).Seconds(), 0.3, "after delivery %d", n+1)
		last = now
	}
}

// A message that only has to wait its turn is not dead-lettered when no more
// may wait: it is held, and its handler told that it ran before.
func TestPullLoop_LimitedMessagesAreHeldNotDeadLettered(t *testing.T) {
	setNakDelay(t, time.Second)
	f := newPullFixture(t, 40)
	f.makeDLQ(t)
	const n = 100
	for range n {
		f.publish(t, "did:dimo:v")
	}
	var served atomic.Int32
	var again atomic.Bool
	turns := make(chan struct{}, n)
	go func() {
		for range n {
			time.Sleep(50 * time.Millisecond)
			turns <- struct{}{}
		}
	}()
	f.run(t, func(ctx context.Context, _ []byte) error {
		if m, ok := MsgMetaFromContext(ctx); ok && m.NumDelivered > 1 {
			again.Store(true)
		}
		select {
		case <-turns:
			served.Add(1)
			return nil
		default:
			return ErrLimited
		}
	})
	require.Eventually(t, func() bool { return served.Load() == n }, 60*time.Second, 20*time.Millisecond)
	assert.Empty(t, f.dead(t))
	assert.True(t, again.Load())
}

// When the dead letter can't be written, the message waits for one that can,
// and its handler is not run again.
func TestPullLoop_DeadLetterIsRetried(t *testing.T) {
	setNakDelay(t, 200*time.Millisecond)
	f := newPullFixture(t, 100)
	var got atomic.Int32
	f.run(t, func(context.Context, []byte) error { got.Add(1); return ErrUpstream })
	f.publish(t, "did:dimo:v")
	require.Eventually(t, func() bool { return got.Load() == 5 }, 10*time.Second, 10*time.Millisecond)
	time.Sleep(300 * time.Millisecond) // the first dead letter has nowhere to go
	assert.Equal(t, 1, f.waiting(t), "still there")
	f.makeDLQ(t)
	require.Eventually(t, func() bool { return len(f.dead(t)) == 1 }, 10*time.Second, 20*time.Millisecond)
	assert.Equal(t, int32(5), got.Load())
}

// A stop cuts handlers short, which says nothing about their messages: none is
// dead-lettered for it, however full the consumer is.
func TestPullLoop_StoppingDeadLettersNothing(t *testing.T) {
	setNakDelay(t, 30*time.Second)
	f := newPullFixture(t, 4) // two may wait
	f.makeDLQ(t)
	for range 8 {
		f.publish(t, "did:dimo:v")
	}
	var running atomic.Int32
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = f.client.PullLoop(ctx, f.cons, 4, func(ctx context.Context, _ []byte) error {
			running.Add(1)
			<-ctx.Done()
			return fmt.Errorf("cut short: %w", ErrUpstream)
		})
	}()
	require.Eventually(t, func() bool { return running.Load() == 4 }, 5*time.Second, 10*time.Millisecond)
	stop()
	<-done
	assert.Empty(t, f.dead(t))
	assert.Equal(t, 8, f.waiting(t))
}

// Holding is for catching up: a service that goes on limiting stops being
// waited for, until it has been quiet for a while.
func TestHoldWindow(t *testing.T) {
	h, now := &holdWindow{}, time.Now()
	assert.True(t, h.open(now))
	assert.True(t, h.open(now.Add(holdFor-time.Second)))
	for d := holdFor; d < 20*holdFor; d += holdFor {
		assert.False(t, h.open(now.Add(d)))
	}
	assert.True(t, h.open(now.Add(30*holdFor)))
}

// A long answer from a failing service does not make the dead letter too large
// to write.
func TestPullLoop_LongReasonIsCut(t *testing.T) {
	setNakDelay(t, 10*time.Millisecond)
	f := newPullFixture(t, 100)
	f.makeDLQ(t)
	f.run(t, func(context.Context, []byte) error {
		return fmt.Errorf("%s: %w", strings.Repeat("<html>\n", 1<<18), ErrUpstream)
	})
	f.publish(t, "did:dimo:v")
	require.Eventually(t, func() bool { return len(f.dead(t)) == 1 }, 10*time.Second, 20*time.Millisecond)
	assert.Less(t, len(f.dead(t)[0]), 2*maxReasonBytes)
}

// Vehicles that fail take at most half of what the consumer may have pending,
// counting what another process sharing the consumer has waiting, even when both
// start on a backlog at the same moment.
func TestPullLoop_WaitingMessagesAreBoundedForAllVehicles(t *testing.T) {
	setNakDelay(t, 30*time.Second)
	const failing, maxAckPending = 600, 400
	f := newPullFixture(t, maxAckPending)
	f.makeDLQ(t)
	for i := range failing {
		f.publish(t, fmt.Sprintf("did:dimo:v%d", i))
	}
	var good atomic.Int32
	handler := func(_ context.Context, payload []byte) error {
		if strings.Contains(string(payload), "good") {
			good.Add(1)
			return nil
		}
		return ErrUpstream
	}
	f.run(t, handler)
	f.run(t, handler)
	f.publish(t, "did:dimo:good")
	require.Eventually(t, func() bool { return good.Load() == 1 }, 10*time.Second, 10*time.Millisecond)
	require.Eventually(t, func() bool { return f.waiting(t)+len(f.dead(t)) == failing }, 10*time.Second, 50*time.Millisecond, "none is lost")
	assert.Greater(t, f.waiting(t), 100)
	assert.Contains(t, f.dead(t)[0], errTooManyWaiting.Error())

	// The count is the server's, so a second later no more wait than half, whoever
	// took it, and an eighth of the half: what both can add at the same moment.
	time.Sleep(2 * pendingAge)
	before := f.waiting(t)
	require.GreaterOrEqual(t, before, maxAckPending/2-maxAckPending/8)
	for i := range 50 {
		f.publish(t, fmt.Sprintf("did:dimo:late%d", i))
	}
	require.Eventually(t, func() bool { return f.waiting(t)+len(f.dead(t)) == failing+50 }, 10*time.Second, 50*time.Millisecond)
	assert.LessOrEqual(t, f.waiting(t), max(before, maxAckPending/2+maxAckPending/16))
}
