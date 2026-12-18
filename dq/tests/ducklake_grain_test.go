// ducklake_grain_test.go pins LAKE_DECODED_PARTITION_GRAIN (node-services #15):
// the time grain of lake.signals/lake.events partitioning is chosen by config,
// a fresh catalog is created with it, and an existing catalog is moved to it by
// one guarded ALTER that a normal reboot never repeats.
package tests

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/dq/internal/materializer"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var (
	dayTransforms   = []string{"identity", "year", "month", "day"}
	monthTransforms = []string{"identity", "year", "month"}
)

// activeTransforms is the table's live partition spec as the catalog records
// it: one transform per partition key, in key order. Empty when unpartitioned.
func activeTransforms(t *testing.T, ctx context.Context, db *sql.DB, table string) []string {
	t.Helper()
	rows, err := db.QueryContext(ctx, `
		SELECT c.transform
		FROM __ducklake_metadata_lake.ducklake_partition_column c
		JOIN __ducklake_metadata_lake.ducklake_partition_info p
		  ON p.partition_id = c.partition_id AND p.table_id = c.table_id
		WHERE p.end_snapshot IS NULL
		  AND p.table_id = (SELECT table_id FROM ducklake_table_info('lake') WHERE table_name = ?)
		ORDER BY c.partition_key_index`, table)
	require.NoError(t, err)
	defer rows.Close() //nolint:errcheck
	out := []string{}
	for rows.Next() {
		var s string
		require.NoError(t, rows.Scan(&s))
		out = append(out, s)
	}
	require.NoError(t, rows.Err())
	return out
}

// flushInlined writes inlined rows out to data files, as din's maintenance does.
func flushInlined(t *testing.T, ctx context.Context, db *sql.DB) {
	t.Helper()
	_, err := db.ExecContext(ctx, `CALL ducklake_flush_inlined_data('lake')`)
	require.NoError(t, err)
}

func snapshotCount(t *testing.T, ctx context.Context, db *sql.DB) int {
	t.Helper()
	var n int
	require.NoError(t, db.QueryRowContext(ctx,
		`SELECT count(*) FROM __ducklake_metadata_lake.ducklake_snapshot`).Scan(&n))
	return n
}

// liveFileKeyCounts returns, for every live lake.signals data file, how many
// partition keys it was written with: 4 under the day grain, 3 under month.
func liveFileKeyCounts(t *testing.T, ctx context.Context, db *sql.DB) []int {
	t.Helper()
	rows, err := db.QueryContext(ctx, `
		SELECT count(*) AS keys
		FROM __ducklake_metadata_lake.ducklake_file_partition_value v
		JOIN __ducklake_metadata_lake.ducklake_data_file f ON f.data_file_id = v.data_file_id
		WHERE f.end_snapshot IS NULL
		  AND f.table_id = (SELECT table_id FROM ducklake_table_info('lake') WHERE table_name = 'signals')
		GROUP BY v.data_file_id ORDER BY keys`)
	require.NoError(t, err)
	defer rows.Close() //nolint:errcheck
	var out []int
	for rows.Next() {
		var k int
		require.NoError(t, rows.Scan(&k))
		out = append(out, k)
	}
	require.NoError(t, rows.Err())
	return out
}

func TestDuckLake_DecodedGrain_FreshCatalog(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		opts []materializer.Option
		want []string
	}{
		{"default is day", nil, dayTransforms},
		{"day", []materializer.Option{materializer.WithPartitionGrain(materializer.GrainDay)}, dayTransforms},
		{"month", []materializer.Option{materializer.WithPartitionGrain(materializer.GrainMonth)}, monthTransforms},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := newLakeService(t, t.TempDir()).DB()
			_, err := materializer.NewDuckLakeMaterializer(ctx, db, zerolog.Nop(), tc.opts...)
			require.NoError(t, err)
			assert.Equal(t, tc.want, activeTransforms(t, ctx, db, "signals"))
			assert.Equal(t, tc.want, activeTransforms(t, ctx, db, "events"))
			// The rollups keep their own (subject_bucket) layout whatever the grain.
			assert.Equal(t, []string{"identity"}, activeTransforms(t, ctx, db, "signals_latest"))
			assert.Equal(t, []string{"identity"}, activeTransforms(t, ctx, db, "events_latest"))
		})
	}
}

// An existing day-grain catalog moves to month with one ALTER per table, the
// next boot changes nothing, rows written under both layouts stay readable,
// and the setting can be turned back.
func TestDuckLake_DecodedGrain_SwitchesExistingCatalogOnce(t *testing.T) {
	ctx := context.Background()
	db := newLakeService(t, t.TempDir()).DB()
	subject := fmt.Sprintf("did:erc721:137:%s:42", vehicleNFT.Hex())
	month := materializer.WithPartitionGrain(materializer.GrainMonth)

	// Day grain (today's default) writes the first row.
	d1 := time.Now().UTC().AddDate(0, 0, -2).Truncate(time.Hour)
	seedRawStatus(t, db, "g-1", subject, d1, speedAt(d1, 50))
	mat, err := materializer.NewDuckLakeMaterializer(ctx, db, zerolog.Nop())
	require.NoError(t, err)
	runner := materializer.New(materializer.Config{ChainID: 137, VehicleNFTAddress: vehicleNFT}, zerolog.Nop()).WithDuckLake(mat)
	require.Equal(t, 1, drainRunner(t, ctx, runner))
	require.Equal(t, dayTransforms, activeTransforms(t, ctx, db, "signals"))
	flushInlined(t, ctx, db) // small inserts sit inlined in the catalog until din's maintenance writes them out

	// First boot with month: both decoded tables move, the rollups don't.
	// The log counts the ALTERs: on DuckDB 2.0.1 a same-spec ALTER mints no
	// snapshot, so only the log can tell a repeated one from none.
	const migrated = "migrated decoded table to the configured partition grain"
	var logs bytes.Buffer
	before := snapshotCount(t, ctx, db)
	_, err = materializer.NewDuckLakeMaterializer(ctx, db, zerolog.New(&logs), month)
	require.NoError(t, err)
	assert.Equal(t, 2, strings.Count(logs.String(), migrated), "one ALTER per decoded table:\n%s", logs.String())
	assert.Equal(t, monthTransforms, activeTransforms(t, ctx, db, "signals"))
	assert.Equal(t, monthTransforms, activeTransforms(t, ctx, db, "events"))
	assert.Equal(t, []string{"identity"}, activeTransforms(t, ctx, db, "signals_latest"))
	assert.Greater(t, snapshotCount(t, ctx, db), before, "the switch is a catalog change")

	// Second boot with month: no ALTER, no new snapshot.
	settled := snapshotCount(t, ctx, db)
	logs.Reset()
	mat, err = materializer.NewDuckLakeMaterializer(ctx, db, zerolog.New(&logs), month)
	require.NoError(t, err)
	assert.Equal(t, settled, snapshotCount(t, ctx, db), "a reboot at the same grain must mint no schema change")
	assert.NotContains(t, logs.String(), migrated, "a reboot at the same grain must issue no ALTER")

	// A row written under the month grain lands in a 3-key file; the old 4-key
	// file stays as it was, and a read sees both rows.
	d2 := time.Now().UTC().AddDate(0, 0, -1).Truncate(time.Hour)
	seedRawStatus(t, db, "g-2", subject, d2, speedAt(d2, 60))
	runner = materializer.New(materializer.Config{ChainID: 137, VehicleNFTAddress: vehicleNFT}, zerolog.Nop()).WithDuckLake(mat)
	require.Equal(t, 1, drainRunner(t, ctx, runner))
	flushInlined(t, ctx, db)
	assert.Equal(t, []int{3, 4}, liveFileKeyCounts(t, ctx, db))
	var n int
	require.NoError(t, db.QueryRowContext(ctx,
		`SELECT count(*) FROM lake.signals WHERE subject = ? AND name = 'speed'`, subject).Scan(&n))
	assert.Equal(t, 2, n)

	// Back to day.
	_, err = materializer.NewDuckLakeMaterializer(ctx, db, zerolog.Nop(), materializer.WithPartitionGrain(materializer.GrainDay))
	require.NoError(t, err)
	assert.Equal(t, dayTransforms, activeTransforms(t, ctx, db, "signals"))
	assert.Equal(t, dayTransforms, activeTransforms(t, ctx, db, "events"))
}

// A table whose layout is neither grain (here: unpartitioned, the state the
// old CREATE-then-ALTER pair could leave) is not re-laid-out by the switch.
func TestDuckLake_DecodedGrain_LeavesUnknownLayoutAlone(t *testing.T) {
	ctx := context.Background()
	db := newLakeService(t, t.TempDir()).DB()
	_, err := materializer.NewDuckLakeMaterializer(ctx, db, zerolog.Nop())
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `ALTER TABLE lake.signals RESET PARTITIONED BY`)
	require.NoError(t, err)

	_, err = materializer.NewDuckLakeMaterializer(ctx, db, zerolog.Nop(), materializer.WithPartitionGrain(materializer.GrainMonth))
	require.NoError(t, err)
	assert.Empty(t, activeTransforms(t, ctx, db, "signals"))
	assert.Equal(t, monthTransforms, activeTransforms(t, ctx, db, "events"))
}
