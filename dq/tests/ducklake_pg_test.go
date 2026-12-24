// ducklake_pg_test.go is the production-shaped DuckLake proof: a real
// PostgreSQL catalog with two independent materializers (the multi-replica
// case) racing the same raw_events delta. Each test has a database of its own on
// the server TEST_DATABASE_URL names:
//
//	TEST_DATABASE_URL='postgres://postgres@127.0.0.1:5432/postgres' \
//	  go test ./dq/tests/ -run '_PG_|Postgres' -v
//
// File-catalog tests cover the logic everywhere; this covers cross-connection
// concurrency that a single-process file catalog cannot.
package tests

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/dq/internal/materializer"
	"github.com/DIMO-Network/node-services/dq/internal/service/duck"
	"github.com/DIMO-Network/node-services/internal/pgtest"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newPGLakeService opens a duck service on a test's own Postgres catalog (dsn is
// pgtest.URL's) and data path. DuckLake keeps the data path in the catalog, so a
// catalog can't be used again with another folder.
func newPGLakeService(t *testing.T, dsn, dataPath string) *duck.Service {
	t.Helper()
	svc, err := duck.NewService(duck.Config{
		DuckLakeEnabled: true,
		CatalogDSN:      dsn,
		DataPath:        dataPath,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = svc.Close() })
	return svc
}

func TestDuckLakePostgres_ConcurrentMaterializers(t *testing.T) {
	t.Parallel()
	dsn := pgtest.URL(t)
	ctx := context.Background()
	dataPath := t.TempDir()
	subject := fmt.Sprintf("did:erc721:137:%s:55", vehicleNFT.Hex())
	day := time.Now().UTC().AddDate(0, 0, -2).Truncate(24 * time.Hour)

	seed := newPGLakeService(t, dsn, dataPath)
	db := seed.DB()
	createRawEvents(t, db)

	const events = 40
	for i := range events {
		seedRawStatus(t, db, fmt.Sprintf("pg-%d", i), subject,
			day.Add(time.Duration(i)*time.Minute), speedAt(day.Add(time.Duration(i)*time.Minute), float64(i)))
	}

	// Two independent materializers (separate connections = the multi-replica
	// shape) drain concurrently, racing the same snapshot deltas.
	run := func() {
		svc := newPGLakeService(t, dsn, dataPath)
		mat, err := materializer.NewDuckLakeMaterializer(ctx, svc.DB(), zerolog.Nop())
		require.NoError(t, err)
		runner := materializer.New(materializer.Config{ChainID: 137, VehicleNFTAddress: vehicleNFT}, zerolog.Nop()).
			WithDuckLake(mat)
		for {
			n, err := runner.RunOnce(ctx)
			require.NoError(t, err)
			if n == 0 {
				return
			}
		}
	}
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() { defer wg.Done(); run() }()
	}
	wg.Wait()

	// Exactly-once across both writers: 40 decoded speed rows, no duplicates.
	var rows int
	require.NoError(t, db.QueryRowContext(ctx,
		"SELECT count(*) FROM lake.signals WHERE subject = ? AND name = 'speed'", subject).Scan(&rows))
	assert.Equal(t, events, rows, "every raw event decoded exactly once under concurrent materializers")

	var dupes int
	require.NoError(t, db.QueryRowContext(ctx, `SELECT count(*) FROM (
		SELECT cloud_event_id, name, timestamp FROM lake.signals
		GROUP BY cloud_event_id, name, timestamp HAVING count(*) > 1)`).Scan(&dupes))
	assert.Zero(t, dupes, "no duplicate decoded rows")
}

// TestDuckLakePostgres_ConcurrentPaginatedFatSnapshot proves finding #1c under a real
// catalog: a SINGLE oversized snapshot (many rows, span can't be count-split) is drained
// by two independent materializers using tiny per-window bounds, so most rows flow
// through intermediate (non-cursor-advancing) windows while both writers race the final
// cursor CAS. Exactly-once must still hold — the intermediate-window idempotency + the
// cursor-coupled final commit are the #1c invariant, exercised across connections that a
// single-process file catalog cannot reproduce.
func TestDuckLakePostgres_ConcurrentPaginatedFatSnapshot(t *testing.T) {
	t.Parallel()
	dsn := pgtest.URL(t)
	ctx := context.Background()
	dataPath := t.TempDir()
	subject := fmt.Sprintf("did:erc721:137:%s:56", vehicleNFT.Hex())
	base := time.Now().UTC().AddDate(0, 0, -2).Truncate(time.Hour)

	seed := newPGLakeService(t, dsn, dataPath)
	db := seed.DB()
	createRawEvents(t, db)

	// ONE snapshot, 50 rows: a single transaction commits them as one snapshot, so the
	// span bound cannot split it — only intra-snapshot pagination can bound the pass.
	const events = 50
	tx, err := db.Begin()
	require.NoError(t, err)
	for i := range events {
		at := base.Add(time.Duration(i) * time.Second)
		ev := deviceStatus(fmt.Sprintf("pgpag-%d", i), subject, at, speedAt(at, float64(i)))
		_, err := tx.ExecContext(ctx,
			`INSERT INTO lake.raw_events (subject, "time", type, id, source, producer, data_content_type, data_version, extras, data)
			 VALUES (?, ?, ?, ?, ?, ?, '', ?, '{}', ?)`,
			ev.Subject, ev.Time.UTC(), ev.Type, ev.ID, ev.Source, ev.Producer, ev.DataVersion, string(ev.Data))
		require.NoError(t, err)
	}
	require.NoError(t, tx.Commit())

	run := func() {
		svc := newPGLakeService(t, dsn, dataPath)
		mat, err := materializer.NewDuckLakeMaterializer(ctx, svc.DB(), zerolog.Nop())
		require.NoError(t, err)
		mat.WithMaxRowsPerWindow(7) // force multi-window pagination of the fat snapshot
		runner := materializer.New(materializer.Config{ChainID: 137, VehicleNFTAddress: vehicleNFT}, zerolog.Nop()).
			WithDuckLake(mat)
		for {
			n, err := runner.RunOnce(ctx)
			require.NoError(t, err)
			if n == 0 {
				return
			}
		}
	}
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() { defer wg.Done(); run() }()
	}
	wg.Wait()

	var rows int
	require.NoError(t, db.QueryRowContext(ctx,
		"SELECT count(*) FROM lake.signals WHERE subject = ? AND name = 'speed'", subject).Scan(&rows))
	assert.Equal(t, events, rows, "paginated fat snapshot decoded exactly once under concurrent materializers")

	var dupes int
	require.NoError(t, db.QueryRowContext(ctx, `SELECT count(*) FROM (
		SELECT cloud_event_id, name, timestamp FROM lake.signals
		GROUP BY cloud_event_id, name, timestamp HAVING count(*) > 1)`).Scan(&dupes))
	assert.Zero(t, dupes, "no duplicate decoded rows across paginated windows")

	// The rollup recompute over the racing writers' output must be exact: every
	// row present once, so count equals the seeded events and recency is the
	// newest reading. (The commit-time incremental fold this once compared
	// against was removed in dq#55 step 5.)
	mat, err := materializer.NewDuckLakeMaterializer(ctx, newPGLakeService(t, dsn, dataPath).DB(), zerolog.Nop())
	require.NoError(t, err)
	require.NoError(t, mat.RecomputeRollup(ctx))
	recomputed := dumpRollupMap(t, ctx, db)
	assert.EqualValues(t, events, recomputed[subject+"|speed"].count, "rollup recompute count is exact under concurrent paginated writers")
	assert.True(t, recomputed[subject+"|speed"].timestamp.Equal(base.Add(time.Duration(events-1)*time.Second).UTC()), "recency is the newest seeded reading (PG)")
}

// TestDuckLakePostgres_Erase runs TestErase_DeletesFinalEraOnly on a Postgres
// catalog, where meta is the Postgres database reached through DuckDB's
// postgres extension (din_erasures read by name, dq_erasures written in its
// own meta transaction, never in a lake one).
func TestDuckLakePostgres_Erase(t *testing.T) {
	t.Parallel()
	dsn := pgtest.URL(t)
	dataPath := t.TempDir()
	svc := newPGLakeService(t, dsn, dataPath)
	db := svc.DB()
	createRawEvents(t, db)
	checkEraseDeletesFinalEraOnly(t, svc, "pgerase")
}
