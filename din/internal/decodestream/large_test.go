package decodestream_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/DIMO-Network/cloudevent"
	"github.com/DIMO-Network/model-garage/pkg/vss"
	"github.com/DIMO-Network/node-services/din/internal/decodestream"
	"github.com/DIMO-Network/node-services/din/internal/stream"
	"github.com/nats-io/nats.go/jetstream"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
)

// passed waits until the bridge is done with every raw event, each delivered to it
// once, and returns the messages with the signal in the order they came.
func passed(t *testing.T, js jetstream.JetStream, events int, signal string) (messages []vss.SignalCloudEvent) {
	t.Helper()
	raw, err := js.Stream(t.Context(), stream.StreamNameFor(0, 1))
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		cons, err := raw.Consumer(t.Context(), "decodestream")
		return err == nil && cons.CachedInfo().Delivered.Stream == uint64(events) && cons.CachedInfo().NumAckPending == 0
	}, 10*time.Second, 20*time.Millisecond, "it is delivered again and again")
	signals, err := js.Stream(t.Context(), decodestream.SignalsStreamName)
	require.NoError(t, err)
	info, err := signals.Info(t.Context())
	require.NoError(t, err)
	for seq := info.State.FirstSeq; seq != 0 && seq <= info.State.LastSeq; seq++ {
		m, err := signals.GetMsg(t.Context(), seq)
		require.NoError(t, err)
		if m.Subject != "dimo.signals."+signal {
			continue
		}
		var ce vss.SignalCloudEvent
		require.NoError(t, json.Unmarshal(m.Data, &ce))
		messages = append(messages, ce)
	}
	return messages
}

func bridged(t *testing.T, events ...*cloudevent.StoredEvent) jetstream.JetStream {
	t.Helper()
	js := setup(t)
	bridge := decodestream.New(decodestream.Config{}, js, zerolog.Nop())
	require.NoError(t, bridge.EnsureStreams(t.Context()))
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); _ = bridge.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	for _, ev := range events {
		require.NoError(t, stream.NewPublisher(js, 1).Publish(t.Context(), ev))
	}
	return js
}

// The readings of one signal are more than a message holds: they go in several, all
// of them and in order, and the event's other signals go once.
func TestBridge_ManyReadingsOfOneSignal(t *testing.T) {
	t.Parallel()
	const readings = 9000
	start := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	signals := []map[string]any{{"name": "isIgnitionOn", "timestamp": start.Format(time.RFC3339Nano), "value": 1}}
	for i := range readings {
		signals = append(signals, map[string]any{"name": "speed", "timestamp": start.Add(time.Duration(i) * time.Millisecond).Format(time.RFC3339Nano), "value": i})
	}
	js := bridged(t, rawStatus("many", vehicleDID(1), start, signals...))

	messages := passed(t, js, 1, "speed")
	require.Greater(t, len(messages), 1)
	got := 0
	for _, m := range messages {
		require.Equal(t, "many", m.ID)
		for _, sig := range vss.UnpackSignals(m) {
			require.InDelta(t, got, sig.Data.ValueNumber, 0)
			got++
		}
	}
	require.Equal(t, readings, got)
	require.Len(t, passed(t, js, 1, "isIgnitionOn"), 1)
}

// One reading that no message holds is left out, and an event whose data is in a blob
// has nothing to decode. Neither comes back, nor holds up what is after it.
func TestBridge_WhatNoMessageHolds(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC().Add(-time.Minute).Truncate(time.Second)
	at := now.Format(time.RFC3339Nano)
	speed := map[string]any{"name": "speed", "timestamp": at, "value": 5}
	// Each "<" takes six bytes once it is encoded again.
	text := map[string]any{"name": "powertrainType", "timestamp": at, "value": strings.Repeat("<", 200_000)}
	raw := rawStatus("text", vehicleDID(1), now, text, speed)
	raw.Data = []byte(strings.ReplaceAll(string(raw.Data), `\u003c`, "<"))
	blob := rawStatus("blob", vehicleDID(2), now, speed)
	blob.Data, blob.DataIndexKey = nil, "cloudevent/blobs/x"
	js := bridged(t, raw, blob, rawStatus("next", vehicleDID(3), now, speed))

	messages := passed(t, js, 3, "speed")
	require.Len(t, messages, 2)
	require.Equal(t, []string{"text", "next"}, []string{messages[0].ID, messages[1].ID})
	require.Empty(t, passed(t, js, 3, "powertrainType"))
}
