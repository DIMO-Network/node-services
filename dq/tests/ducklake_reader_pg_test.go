package tests

import (
	"database/sql"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/dq/internal/materializer"
	"github.com/DIMO-Network/node-services/internal/pgtest"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestDuckLakePostgres_ReadDuringMaterialize is what a node does all day: query
// pods (separate DuckDB services on the shared Postgres catalog) read a vehicle
// while the materializer pod decodes new readings, folds settled days into
// signals_latest and recomputes the vehicle after a late reading. A fold and a
// recompute each DELETE and INSERT the vehicle's row in one transaction, so a
// reader sees exactly one row at every moment, and neither the row's newest
// reading nor the number of decoded readings ever goes back.
func TestDuckLakePostgres_ReadDuringMaterialize(t *testing.T) {
	t.Parallel()
	dsn := pgtest.URL(t)
	ctx := t.Context()
	dataPath := t.TempDir()
	subject := fmt.Sprintf("did:erc721:137:%s:77", vehicleNFT.Hex())
	const days, perDay = 6, 10
	first := time.Now().UTC().AddDate(0, 0, -days-1).Truncate(24 * time.Hour)
	day := func(d int) time.Time { return first.AddDate(0, 0, d) }

	db := newPGLakeService(t, dsn, dataPath).DB()
	createRawEvents(t, db)
	seedDay := func(d, from, to int) {
		for i := from; i < to; i++ {
			at := day(d).Add(time.Duration(i) * time.Minute)
			seedRawStatus(t, db, fmt.Sprintf("rd-%d-%d", d, i), subject, at, speedAt(at, float64(i)))
		}
	}

	mat, err := materializer.NewDuckLakeMaterializer(ctx, newPGLakeService(t, dsn, dataPath).DB(), zerolog.Nop())
	require.NoError(t, err)
	runner := materializer.New(materializer.Config{ChainID: 137, VehicleNFTAddress: vehicleNFT}, zerolog.Nop()).
		WithDuckLake(mat)

	// The first refresh fills an empty rollup bucket by bucket; from then on the
	// vehicle has its row.
	seedDay(0, 0, perDay)
	drainNoFlush(t, ctx, runner)
	refreshRollup(t, ctx, mat, day(1))

	const readers = 3
	readerDBs := make([]*sql.DB, readers)
	for i := range readerDBs {
		readerDBs[i] = newPGLakeService(t, dsn, dataPath).DB()
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	reads := make([]int, readers)
	for r, rdb := range readerDBs {
		wg.Go(func() {
			var newest time.Time
			decoded := 0
			for {
				select {
				case <-stop:
					return
				default:
				}
				var rows, n int
				var at sql.NullTime
				if !assert.NoError(t, rdb.QueryRowContext(ctx,
					`SELECT count(*), max("timestamp") FROM lake.signals_latest WHERE subject = ? AND name = 'speed'`, subject).Scan(&rows, &at)) ||
					!assert.NoError(t, rdb.QueryRowContext(ctx,
						`SELECT count(*) FROM lake.signals WHERE subject = ? AND name = 'speed'`, subject).Scan(&n)) ||
					!assert.Equal(t, 1, rows, "the vehicle has one row in signals_latest") ||
					!assert.False(t, at.Time.Before(newest), "newest reading went back from %s to %s", newest, at.Time) ||
					!assert.GreaterOrEqual(t, n, decoded, "decoded readings went missing") {
					return
				}
				newest, decoded = at.Time, n
				reads[r]++
			}
		})
	}
	stopReaders := sync.OnceFunc(func() { close(stop); wg.Wait() })
	defer stopReaders()

	for d := 1; d < days; d++ {
		seedDay(d, 0, perDay)
		seedDay(d-1, perDay, perDay+1) // late: that day is in the rollup already
		drainNoFlush(t, ctx, runner)
		require.NoError(t, mat.RunDailyRollupRefresh(ctx, day(d+1)))
	}
	stopReaders()
	for r := range reads {
		assert.Greater(t, reads[r], days, "reader %d read while the materializer worked", r)
	}

	const total = days*perDay + days - 1
	assert.Equal(t, total, countSpeed(t, db, subject, time.Time{}))
	got := dumpRollupMap(t, ctx, db)[subject+"|speed"]
	assert.EqualValues(t, total, got.count)
	assert.True(t, got.timestamp.Equal(day(days-1).Add((perDay-1)*time.Minute)), "newest reading: %s", got.timestamp)
}
