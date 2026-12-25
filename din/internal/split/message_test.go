package split

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/DIMO-Network/cloudevent"
	"github.com/DIMO-Network/node-services/din/internal/natsembed"
	"github.com/DIMO-Network/node-services/din/internal/stream"
	"github.com/nats-io/nats.go/jetstream"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
)

// Whatever stays inline is a message that NATS takes: with data of any size around
// the limit, as JSON or in base64, and also with the largest header that din takes.
func TestMaybeSplit_WhatStaysInlineFitsAMessage(t *testing.T) {
	t.Parallel()
	srv, err := natsembed.Run(natsembed.Config{StoreDir: t.TempDir(), MaxStore: 1 << 40})
	require.NoError(t, err)
	t.Cleanup(srv.Shutdown)
	conn, err := natsembed.Connect(srv)
	require.NoError(t, err)
	t.Cleanup(conn.Close)
	js, err := jetstream.New(conn)
	require.NoError(t, err)
	_, err = stream.EnsureStreams(t.Context(), js, stream.DefaultConfig(), zerolog.Nop())
	require.NoError(t, err)
	publisher := stream.NewPublisher(js, 1)

	const mib = 1 << 20
	inline, blobs := 0, 0
	for _, size := range []int{700_000, 780_000, 786_432, 1_000_000, mib - 20_000, mib - 16_000, mib - 8_000, mib - 1_000, mib - 14, mib, mib + 1, 2 * mib} {
		for _, header := range []int{0, 7_600} {
			id := fmt.Sprint(size, header)
			json, binary := makeJSONEvent("json"+id, "did:dimo:a", size), makeBase64Event("binary"+id, "did:dimo:a", "application/pdf", bytes.Repeat([]byte("x"), size))
			for _, ev := range []cloudevent.RawEvent{json, binary} {
				ev.Producer = strings.Repeat("p", header/2)
				ev.Source = strings.Repeat("s", header/2)
				stored, err := New(newFakeStore(), "", 0).MaybeSplit(t.Context(), ev)
				require.NoError(t, err)
				require.NoError(t, publisher.Publish(t.Context(), &stored), "%s: in a blob: %t", ev.ID[:12], stored.DataIndexKey != "")
				if stored.DataIndexKey == "" {
					inline++
				} else {
					blobs++
				}
			}
		}
	}
	require.Equal(t, 11, inline)
	require.Equal(t, 37, blobs)
}
