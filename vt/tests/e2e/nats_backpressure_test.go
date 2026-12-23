package e2e_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/vt/internal/config"
	vtnats "github.com/DIMO-Network/node-services/vt/internal/nats"
	nc "github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
)

// TestPullLoopBackpressureDoesNotDLQ verifies the D fix end-to-end: a
// handler that returns ErrBackpressure on every delivery gets long nak
// delays instead of burning through MaxDeliver and DLQing. Without the fix,
// MaxDeliver=3 attempts would land the message in the DLQ at once. With it,
// the attempts are spread out, and only the last one parks the message in the
// DLQ: JetStream would not deliver it again, so anything else loses it.
func TestPullLoopBackpressureDoesNotDLQ(t *testing.T) {
	t.Parallel()
	server := setupMockNATSServer(t)
	t.Cleanup(func() { _ = server.Close() })

	conn, err := nc.Connect(server.URL())
	require.NoError(t, err)
	t.Cleanup(conn.Close)
	js, err := jetstream.New(conn)
	require.NoError(t, err)

	suffix := time.Now().Format("150405000")
	// Tight settings so the test runs fast: BackpressureNakDelay is the
	// dominant timer (default 30s). Override it so the test finishes in
	// reasonable time without weakening the assertion.
	original := vtnats.BackpressureNakDelay
	vtnats.BackpressureNakDelay = 500 * time.Millisecond
	t.Cleanup(func() { vtnats.BackpressureNakDelay = original })

	streamName := "BP_SIG_" + suffix
	dlqName := "BP_DLQ_" + suffix
	_, err = js.CreateOrUpdateStream(t.Context(), jetstream.StreamConfig{
		Name:      streamName,
		Subjects:  []string{"bp.signals.>"},
		Retention: jetstream.LimitsPolicy,
		Storage:   jetstream.FileStorage,
		MaxAge:    time.Minute,
	})
	require.NoError(t, err)
	_, err = js.CreateOrUpdateStream(t.Context(), jetstream.StreamConfig{
		Name:      dlqName,
		Subjects:  []string{"bp.dlq.>"},
		Retention: jetstream.LimitsPolicy,
		Storage:   jetstream.FileStorage,
		MaxAge:    time.Minute,
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = js.DeleteStream(context.Background(), streamName)
		_ = js.DeleteStream(context.Background(), dlqName)
	})

	client, err := vtnats.Connect(t.Context(), config.NATSSettings{
		Mode:           "exclusive",
		URL:            server.URL(),
		Name:           "vt-bp-" + suffix,
		SignalsStream:  streamName,
		SignalsSubject: "bp.signals.>",
		DLQStream:      dlqName,
		DLQSubject:     "bp.dlq.>",
		MaxDeliver:     3,
		MaxAckPending:  100,
		AckWait:        2 * time.Second,
		FetchBatch:     10,
	}, zerolog.Nop())
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })

	cons, err := client.EnsureConsumer(t.Context(), vtnats.ConsumerSpec{
		Stream:         streamName,
		Durable:        "bp-cons-" + suffix,
		FilterSubjects: []string{"bp.signals.>"},
		DeliverPolicy:  jetstream.DeliverAllPolicy,
		MaxDeliver:     3,
		AckWait:        2 * time.Second,
		MaxAckPending:  100,
	})
	require.NoError(t, err)

	var deliveries atomic.Uint64
	bpHandler := func(_ context.Context, _ []byte) error {
		deliveries.Add(1)
		return fmt.Errorf("simulated dispatch saturation: %w", vtnats.ErrBackpressure)
	}

	pullCtx, pullCancel := context.WithCancel(t.Context())
	t.Cleanup(pullCancel)
	go func() {
		_ = client.PullLoop(pullCtx, cons, 4, bpHandler)
	}()

	_, err = client.Publish(t.Context(), "bp.signals.speed", []byte(`{"x":1}`))
	require.NoError(t, err)

	// Watch for redelivery. With MaxDeliver=3 and BackpressureNakDelay=500ms,
	// we expect at most 3 attempts over ~1s+ wall time. Without the fix the
	// same 3 attempts would happen back-to-back in <100ms and land DLQ.
	require.Eventually(t, func() bool { return deliveries.Load() >= 2 }, 2*time.Second, 50*time.Millisecond, "at least 2 backpressure redeliveries")

	// Now assert the DLQ stream stays empty. If the backpressure path were
	// not honoured, MaxDeliver=3 would have already landed the message in
	// the DLQ during the eventually loop above.
	dlqStream, err := js.Stream(t.Context(), dlqName)
	require.NoError(t, err)
	info, err := dlqStream.Info(t.Context())
	require.NoError(t, err)
	require.Equal(t, uint64(0), info.State.Msgs, "DLQ must be empty while attempts are left")

	require.Eventually(t, func() bool {
		info, err := dlqStream.Info(t.Context())
		return err == nil && info.State.Msgs == 1
	}, 10*time.Second, 50*time.Millisecond, "the last attempt parks the message instead of losing it")
	require.Equal(t, uint64(3), deliveries.Load(), "after MaxDeliver attempts, no fewer and no more")
}

// TestPullLoopOneVehicleCannotStallTheRest: every message of one vehicle fails
// for want of the org host, more of them than the consumer may have pending.
// Another vehicle's message still gets through, and none is lost.
//
// Not parallel: it needs BackpressureNakDelay at its default.
func TestPullLoopOneVehicleCannotStallTheRest(t *testing.T) {
	server := setupMockNATSServer(t)
	t.Cleanup(func() { _ = server.Close() })
	conn, err := nc.Connect(server.URL())
	require.NoError(t, err)
	t.Cleanup(conn.Close)
	js, err := jetstream.New(conn)
	require.NoError(t, err)
	for name, subject := range map[string]string{"STALL_SIG": "stall.signals.>", "STALL_DLQ": "stall.dlq.>"} {
		_, err = js.CreateOrUpdateStream(t.Context(), jetstream.StreamConfig{Name: name, Subjects: []string{subject}, MaxAge: time.Minute})
		require.NoError(t, err)
	}
	client, err := vtnats.Connect(t.Context(), config.NATSSettings{
		Mode: "exclusive", URL: server.URL(), Name: "vt-stall",
		SignalsStream: "STALL_SIG", SignalsSubject: "stall.signals.>", DLQStream: "STALL_DLQ", DLQSubject: "stall.dlq.>",
		MaxDeliver: 5, MaxAckPending: 300, AckWait: 45 * time.Second, FetchBatch: 10,
	}, zerolog.Nop())
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	cons, err := client.EnsureConsumer(t.Context(), vtnats.ConsumerSpec{
		Stream: "STALL_SIG", Durable: "stall-cons", FilterSubjects: []string{"stall.signals.>"},
		DeliverPolicy: jetstream.DeliverAllPolicy, MaxDeliver: 5, AckWait: 45 * time.Second, MaxAckPending: 300,
	})
	require.NoError(t, err)

	const bad = 400
	for range bad {
		_, err = client.Publish(t.Context(), "stall.signals.speed", []byte(`{"subject":"did:dimo:bad"}`))
		require.NoError(t, err)
	}
	_, err = client.Publish(t.Context(), "stall.signals.speed", []byte(`{"subject":"did:dimo:good"}`))
	require.NoError(t, err)

	good := make(chan struct{})
	pullCtx, pullCancel := context.WithCancel(t.Context())
	t.Cleanup(pullCancel)
	go func() {
		_ = client.PullLoop(pullCtx, cons, 4, func(_ context.Context, payload []byte) error {
			if bytes.Contains(payload, []byte("good")) {
				close(good)
				return nil
			}
			return fmt.Errorf("org host: 503: %w", vtnats.ErrUpstream)
		})
	}()
	select {
	case <-good:
	case <-time.After(15 * time.Second):
		t.Fatal("one vehicle's failing messages hold up another's")
	}
	dlq, err := js.Stream(t.Context(), "STALL_DLQ")
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		dlqInfo, err := dlq.Info(t.Context())
		if err != nil {
			return false
		}
		consInfo, err := cons.Info(t.Context())
		return err == nil && dlqInfo.State.Msgs+uint64(consInfo.NumAckPending) == bad && consInfo.NumAckPending > 100 && consInfo.NumAckPending <= 150
	}, 10*time.Second, 50*time.Millisecond, "each of its messages is waiting, in half of what may be pending, or in the DLQ")
}

// TestPullLoopRealErrorDLQs is the counter-assertion: a non-backpressure
// handler error DOES land in the DLQ after MaxDeliver. This pins the D fix
// to "only ErrBackpressure gets special treatment".
func TestPullLoopRealErrorDLQs(t *testing.T) {
	t.Parallel()
	server := setupMockNATSServer(t)
	t.Cleanup(func() { _ = server.Close() })

	conn, err := nc.Connect(server.URL())
	require.NoError(t, err)
	t.Cleanup(conn.Close)
	js, err := jetstream.New(conn)
	require.NoError(t, err)

	suffix := time.Now().Format("150405000")
	streamName := "ERR_SIG_" + suffix
	dlqName := "ERR_DLQ_" + suffix
	_, err = js.CreateOrUpdateStream(t.Context(), jetstream.StreamConfig{
		Name:      streamName,
		Subjects:  []string{"err.signals.>"},
		Retention: jetstream.LimitsPolicy,
		Storage:   jetstream.FileStorage,
		MaxAge:    time.Minute,
	})
	require.NoError(t, err)
	_, err = js.CreateOrUpdateStream(t.Context(), jetstream.StreamConfig{
		Name:      dlqName,
		Subjects:  []string{"err.dlq.>"},
		Retention: jetstream.LimitsPolicy,
		Storage:   jetstream.FileStorage,
		MaxAge:    time.Minute,
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = js.DeleteStream(context.Background(), streamName)
		_ = js.DeleteStream(context.Background(), dlqName)
	})

	client, err := vtnats.Connect(t.Context(), config.NATSSettings{
		Mode:           "exclusive",
		URL:            server.URL(),
		Name:           "vt-err-" + suffix,
		SignalsStream:  streamName,
		SignalsSubject: "err.signals.>",
		DLQStream:      dlqName,
		DLQSubject:     "err.dlq.>",
		MaxDeliver:     2,
		MaxAckPending:  100,
		AckWait:        time.Second,
		FetchBatch:     10,
	}, zerolog.Nop())
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })

	cons, err := client.EnsureConsumer(t.Context(), vtnats.ConsumerSpec{
		Stream:         streamName,
		Durable:        "err-cons-" + suffix,
		FilterSubjects: []string{"err.signals.>"},
		DeliverPolicy:  jetstream.DeliverAllPolicy,
		MaxDeliver:     2,
		AckWait:        time.Second,
		MaxAckPending:  100,
		BackOff:        []time.Duration{200 * time.Millisecond},
	})
	require.NoError(t, err)

	pullCtx, pullCancel := context.WithCancel(t.Context())
	t.Cleanup(pullCancel)
	go func() {
		_ = client.PullLoop(pullCtx, cons, 4, func(_ context.Context, _ []byte) error {
			return errors.New("permanent failure")
		})
	}()
	_, err = client.Publish(t.Context(), "err.signals.speed", []byte(`{"x":1}`))
	require.NoError(t, err)

	require.Eventually(t, func() bool {
		dlqStream, err := js.Stream(t.Context(), dlqName)
		if err != nil {
			return false
		}
		info, err := dlqStream.Info(t.Context())
		return err == nil && info.State.Msgs > 0
	}, 15*time.Second, 200*time.Millisecond, "real handler error must land in DLQ after MaxDeliver")
}
