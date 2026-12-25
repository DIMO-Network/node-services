package tests

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/DIMO-Network/cloudevent"
	"github.com/DIMO-Network/node-services/din/internal/decodestream"
	"github.com/DIMO-Network/node-services/din/internal/erase"
	"github.com/DIMO-Network/node-services/din/internal/lake"
	"github.com/DIMO-Network/node-services/din/internal/natsembed"
	"github.com/DIMO-Network/node-services/din/internal/sink"
	"github.com/DIMO-Network/node-services/din/internal/stream"
	"github.com/DIMO-Network/node-services/internal/pgtest"
	"github.com/nats-io/nats.go/jetstream"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The catalog's database goes back to an earlier moment. What din has stored since is
// still in the WAL, and Replay brings it back while din runs: all of it, but nothing of
// a car that was erased, and nothing is decoded for the webhooks a second time.
func TestReplay_AfterTheCatalogWentBack(t *testing.T) {
	for _, partitions := range []int{1, 2} {
		t.Run(fmt.Sprintf("%d partitions", partitions), func(t *testing.T) {
			ctx, dsn, data := t.Context(), pgtest.URL(t), t.TempDir()
			srv, err := natsembed.Run(natsembed.Config{StoreDir: t.TempDir(), MaxStore: 1 << 40})
			require.NoError(t, err)
			t.Cleanup(srv.Shutdown)
			conn, err := natsembed.Connect(srv)
			require.NoError(t, err)
			t.Cleanup(conn.Close)
			js, err := jetstream.New(conn)
			require.NoError(t, err)
			cfg := stream.DefaultConfig()
			cfg.Partitions = partitions
			raw, err := stream.EnsureStreams(ctx, js, cfg, zerolog.Nop())
			require.NoError(t, err)
			_, err = stream.Replay(ctx, js, partitions)
			require.ErrorIs(t, err, jetstream.ErrConsumerNotFound, "no sink has run yet")

			// din on the catalog at dsn, until it is stopped.
			start := func(dsn string) (lk *lake.Lake, stop func()) {
				lk, err := lake.Open(ctx, lake.Config{CatalogDSN: dsn, DataPath: data, Encrypted: true})
				require.NoError(t, err)
				run, cancel := context.WithCancel(ctx)
				done := make(chan error, partitions+1)
				for i, s := range raw {
					c, err := s.CreateOrUpdateConsumer(ctx, jetstream.ConsumerConfig{Durable: stream.SinkConsumer(i, partitions), AckPolicy: jetstream.AckExplicitPolicy, AckWait: 5 * time.Minute})
					require.NoError(t, err)
					w, err := lk.NewWriter(ctx, lake.RawTable)
					require.NoError(t, err)
					go func() {
						done <- errors.Join(sink.New(sink.Config{MaxAge: 200 * time.Millisecond, MinFlushBytes: 1}, c, w, zerolog.Nop()).Run(run), w.Close())
					}()
				}
				bridge := decodestream.New(decodestream.Config{StreamPartitions: partitions}, js, zerolog.Nop())
				require.NoError(t, bridge.EnsureStreams(ctx))
				go func() { done <- bridge.Run(run) }()
				return lk, func() {
					cancel()
					for range partitions + 1 {
						assert.NoError(t, <-done)
					}
				}
			}
			publisher := stream.NewPublisher(js, partitions)
			publish := func(from, to int, cars ...string) {
				for i := from; i < to; i++ {
					at := time.Now().UTC().Truncate(time.Millisecond)
					require.NoError(t, publisher.Publish(ctx, &cloudevent.StoredEvent{RawEvent: cloudevent.RawEvent{CloudEventHeader: cloudevent.CloudEventHeader{
						SpecVersion: "1.0", Type: cloudevent.TypeStatus, Subject: cars[i%len(cars)], Source: testRelay, Producer: cars[i%len(cars)], ID: fmt.Sprint(i), Time: at, DataVersion: "default/v1.0"},
						Data: json.RawMessage(fmt.Sprintf(`{"signals":[{"name":"speed","timestamp":%q,"value":%d}]}`, at.Format(time.RFC3339Nano), i))}}))
				}
			}
			count := func(lk *lake.Lake, what, where string) (n int) {
				require.NoError(t, lk.DB().QueryRowContext(ctx, "SELECT count("+what+") FROM lake.raw_events WHERE "+where).Scan(&n))
				return n
			}
			stored := func(lk *lake.Lake, rows int) {
				t.Helper()
				require.Eventually(t, func() bool { return count(lk, "*", "true") >= rows }, 30*time.Second, 50*time.Millisecond, "%d rows", rows)
			}
			decoded := func() (n uint64) {
				for i, s := range raw {
					name := "decodestream"
					if partitions > 1 {
						name += fmt.Sprintf("-p%03d", i)
					}
					c, err := s.Consumer(ctx, name)
					require.NoError(t, err)
					n += c.CachedInfo().Delivered.Consumer
				}
				return n
			}

			lk, stop := start(dsn)
			publish(0, 40, carDID(1), carDID(2), carDID(3), carDID(4))
			stored(lk, 40)
			stop()
			require.NoError(t, lk.Close())
			earlier := pgtest.Copy(t, dsn)

			lk, stop = start(dsn)
			publish(40, 100, carDID(1), carDID(2), carDID(3), carDID(4), carDID(5))
			stored(lk, 100)
			require.Eventually(t, func() bool { return decoded() == 100 }, 30*time.Second, 50*time.Millisecond)
			purged, err := stream.PurgeSubject(ctx, js, carDID(5), partitions)
			require.NoError(t, err)
			require.True(t, purged)
			stop()
			require.NoError(t, lk.Close())

			lk, stop = start(earlier)
			defer func() {
				stop()
				require.NoError(t, lk.Close())
			}()
			publish(100, 110, carDID(1))
			stored(lk, 50)
			assert.Equal(t, 50, count(lk, "DISTINCT id", "true"), "by itself din goes on after the last event that it stored in the lost catalog")

			back, err := stream.Replay(ctx, js, partitions)
			require.NoError(t, err)
			require.Len(t, back, partitions)
			var events uint64
			for _, r := range back {
				events += r.Events
				assert.WithinDuration(t, time.Now(), r.Oldest, time.Minute)
			}
			assert.EqualValues(t, 98, events, "all but the erased car's 12")
			stored(lk, 50+98)
			assert.Equal(t, 98, count(lk, "DISTINCT id", "true"))
			assert.Zero(t, count(lk, "*", "subject = '"+carDID(5)+"'"), "the erased car")
			publish(110, 111, carDID(1))
			stored(lk, 50+98+1)
			assert.EqualValues(t, 111, decoded(), "each event once, so no webhook is called again")

			// A car that was deleted while din was away came back with the others, and goes.
			require.NoError(t, erase.EnsureTables(ctx, lk.DB()))
			require.NotZero(t, count(lk, "*", "subject = '"+carDID(4)+"'"))
			eraser := erase.New(erase.Config{Settle: time.Nanosecond}, nil, lk, nil, func(ctx context.Context, car string) (bool, error) {
				return stream.PurgeSubject(ctx, js, car, partitions)
			}, zerolog.Nop())
			x, err := eraser.Step(ctx, erase.Erasure{Subject: carDID(4), ConfirmedAt: time.Now()})
			require.NoError(t, err)
			assert.NotNil(t, x.LakeDoneAt)
			assert.Zero(t, count(lk, "*", "subject = '"+carDID(4)+"'"))
		})
	}
}
