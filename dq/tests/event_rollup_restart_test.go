package tests

import (
	"context"
	"database/sql"
	"fmt"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/dq/internal/materializer"
	"github.com/DIMO-Network/node-services/internal/pgtest"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// runFor runs the materializer's own loop until cond holds, then stops it the way
// a pod is stopped. The loop never flushes by itself: the interval is an hour.
func runFor(t *testing.T, db *sql.DB, cond func() bool) {
	t.Helper()
	mat, err := materializer.NewDuckLakeMaterializer(t.Context(), db, zerolog.Nop())
	require.NoError(t, err)
	r := materializer.New(materializer.Config{ChainID: 137, VehicleNFTAddress: vehicleNFT,
		PollInterval: 20 * time.Millisecond, RollupInterval: time.Hour}, zerolog.Nop()).WithDuckLake(mat)
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()
	ok := assert.Eventually(t, cond, 20*time.Second, 20*time.Millisecond)
	stop()
	require.NoError(t, <-done)
	require.True(t, ok)
}

func eventCount(t *testing.T, db *sql.DB, subject string) (n int64) {
	t.Helper()
	require.NoError(t, db.QueryRowContext(t.Context(), "SELECT count(*) FROM lake.events WHERE subject = ?", subject).Scan(&n))
	return n
}

// events_latest is recomputed after the events are committed, for the cars that the
// process remembers. One that is stopped does it before it ends.
func TestEventRollup_IsFlushedAtAStop(t *testing.T) {
	svc := newLakeService(t, t.TempDir())
	db := svc.DB()
	f := seedEraseFixture(t, svc, "stop")
	runFor(t, db, func() bool { return eventCount(t, db, f.s) == 2 && eventCount(t, db, f.r) == 1 })
	_, n, _, _ := eventsLatestRow(t, db, f.s, evEngineBlock)
	assert.Equal(t, int64(2), n)
}

// One that is killed can't: the next start finds the cars whose events were
// committed since the last flush, also when more than one was killed in a row, and
// when din has compacted the lake meanwhile.
func TestEventRollup_CatchesUpAfterAKill(t *testing.T) {
	for _, tc := range []struct {
		name     string
		killed   int
		events   int // of each one that was killed, 1 where unset
		before   func(t *testing.T, db *sql.DB)
		postgres bool
	}{
		{name: "killed", killed: 1},
		{name: "killed, on a Postgres catalog", killed: 1, postgres: true},
		{name: "killed twice", killed: 2},
		{name: "with so many events that they are in files", killed: 1, events: 40},
		{name: "in the middle of a flush", killed: 1, before: func(t *testing.T, db *sql.DB) {
			_, err := db.ExecContext(t.Context(), "INSERT INTO lake.events_latest SELECT * REPLACE ('did:dimo:another' AS subject) FROM lake.events_latest LIMIT 1")
			require.NoError(t, err)
		}},
		{name: "compacted since", killed: 1, before: func(t *testing.T, db *sql.DB) {
			for _, q := range []string{"CALL ducklake_flush_inlined_data('lake')", "CALL ducklake_merge_adjacent_files('lake')"} {
				_, err := db.ExecContext(t.Context(), q)
				require.NoError(t, err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := newLakeService(t, t.TempDir())
			if tc.postgres {
				svc = newPGLakeService(t, pgtest.URL(t), t.TempDir())
				createRawEvents(t, svc.DB())
			}
			db := svc.DB()
			f := seedEraseFixture(t, svc, "kill")
			first, _ := incrRunner(t, t.Context(), db)
			drainNoFlush(t, t.Context(), first)
			require.NoError(t, first.FlushEventRollup(t.Context()))

			// A car with no earlier event: those of the last hour are looked at again anyway.
			car := fmt.Sprintf("did:erc721:137:%s:63", vehicleNFT.Hex())
			at, perKill := f.T.Add(2*time.Hour), max(1, tc.events)
			for i := range tc.killed {
				var events []map[string]any
				for range perKill {
					at = at.Add(time.Minute)
					events = append(events, eventAt(evEngineBlock, at))
				}
				seedRawEvent(t, svc, deviceEvents("later-"+at.Format(time.Kitchen), car, at, events...))
				killed, _ := incrRunner(t, t.Context(), db)
				drainNoFlush(t, t.Context(), killed)
				require.Equal(t, int64((i+1)*perKill), eventCount(t, db, car))
			}
			if tc.before != nil {
				tc.before(t, db)
			}
			flushed, _, _, _ := eventsLatestRow(t, db, car, evEngineBlock)
			require.False(t, flushed, "the killed ones flushed")

			runFor(t, db, func() bool {
				_, n, _, last := eventsLatestRow(t, db, car, evEngineBlock)
				return n == int64(tc.killed*perKill) && last.Equal(at)
			})
		})
	}
}
