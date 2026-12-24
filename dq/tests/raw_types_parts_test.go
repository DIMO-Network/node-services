package tests

import (
	"context"
	"database/sql"
	"fmt"
	"math/rand/v2"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/dq/internal/materializer"
	"github.com/DIMO-Network/node-services/dq/internal/service/duck"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// rawTypesRows reads query as "subject type count first last".
func rawTypesRows(t *testing.T, db *sql.DB, query string) []string {
	t.Helper()
	rows, err := db.QueryContext(t.Context(), "SELECT subject, type, count, epoch_us(first_seen), epoch_us(last_seen) FROM ("+query+") ORDER BY ALL")
	require.NoError(t, err)
	defer rows.Close() //nolint:errcheck
	out := []string{}
	for rows.Next() {
		var subject, typ string
		var count, first, last int64
		require.NoError(t, rows.Scan(&subject, &typ, &count, &first, &last))
		out = append(out, fmt.Sprintln(subject, typ, count, first, last))
	}
	require.NoError(t, rows.Err())
	return out
}

// The rebuild goes over the lake in parts and an erasure over its cars alone. Both must
// leave what one pass over everything finds, wherever the parts are cut: with an event
// delivered twice around midnight, tombstones far from their events, events that come
// late, and events that are gone.
func TestRawTypes_InPartsAsAtOnce(t *testing.T) {
	seed := uint64(time.Now().UnixNano())
	t.Logf("seed %d", seed)
	r := rand.New(rand.NewPCG(seed, 0))
	pick := func(of ...string) string { return of[r.IntN(len(of))] }
	ctx := context.Background()
	for range 3 {
		svc := newLakeService(t, t.TempDir())
		db := svc.DB()
		mat, err := materializer.NewDuckLakeMaterializer(ctx, db, zerolog.Nop())
		require.NoError(t, err)
		midnight := time.Now().UTC().Truncate(24 * time.Hour)
		car := func() string { return fmt.Sprintf("did:dimo:car%d", r.IntN(4)) }
		insert := func(subject, typ, id, source, voids string, at time.Time) {
			_, err := db.ExecContext(ctx, `INSERT INTO lake.raw_events (subject, "time", type, id, source, voids_id) VALUES (?, ?, ?, ?, ?, ?)`,
				subject, at, typ, id, source, voids)
			require.NoError(t, err)
		}
		for step := range 3 {
			for range 1 + r.IntN(25) {
				subject, typ, id, source := car(), pick("dimo.status", "dimo.events", "dimo.attestation"), fmt.Sprint(r.IntN(30)), pick("a", "b")
				at := midnight.AddDate(0, 0, -r.IntN(400))
				if r.IntN(2) == 0 {
					at = at.Add(time.Duration(r.Int64N(int64(24 * time.Hour))))
				} else { // the first or the last second of a day
					at = at.Add(time.Duration(r.IntN(2)*86400-r.IntN(2)) * time.Second).Add(time.Duration(r.IntN(1000)) * time.Millisecond)
				}
				insert(subject, typ, id, source, "", at)
				for range r.IntN(3) { // delivered again
					insert(subject, typ, id, source, "", at.Truncate(time.Second).Add(time.Duration(r.IntN(1000))*time.Millisecond))
				}
				if r.IntN(5) == 0 {
					insert(subject, "dimo.tombstone", "void-"+id, pick("a", "b"), id, midnight.AddDate(0, 0, -r.IntN(400)))
				}
			}
			mat.WithRawTypesChunkRows(1 + r.Int64N(20))
			require.NoError(t, mat.RecomputeRawTypesRollup(ctx))
			require.Equal(t, rawTypesRows(t, db, duck.RawTypesRollupSelect("TRUE", false)), rawTypesRows(t, db, "FROM lake.raw_types_latest"), "step %d", step)

			erased, from := car(), midnight.AddDate(0, 0, -r.IntN(400))
			bound := &from
			if r.IntN(2) == 0 {
				bound = nil
			}
			dinDeleteRaw(t, db, erased, bound)
			markErased(t, db, erased, bound, true)
			_, err = db.ExecContext(ctx, "DELETE FROM meta.dq_erasures") // it may be the same car again
			require.NoError(t, err)
			_, err = db.ExecContext(ctx, "DELETE FROM meta.din_erasures WHERE subject <> ?", erased)
			require.NoError(t, err)
			n, err := mat.EraseDue(ctx)
			require.NoError(t, err)
			require.Equal(t, 1, n)
			require.Equal(t, rawTypesRows(t, db, duck.RawTypesRollupSelect("TRUE", false)), rawTypesRows(t, db, "FROM lake.raw_types_latest"), "step %d, erased %s from %v", step, erased, bound)
		}
	}
}

// A lake of any size must be rebuilt within the space that DuckDB may spill to, and an
// erasure must not depend on that space at all.
func TestRawTypes_LargerThanTheSpillSpace(t *testing.T) {
	ctx, dir := context.Background(), t.TempDir()
	svc, err := duck.NewService(duck.Config{DuckLakeEnabled: true, CatalogDSN: dir + "/catalog.ducklake", DataPath: dir + "/lakedata",
		DuckDBMemoryLimit: "100MiB", DuckDBThreads: 1, TempDirectory: dir + "/spill", DuckDBMaxTempDirectorySize: "60MiB"})
	require.NoError(t, err)
	t.Cleanup(func() { _ = svc.Close() })
	db := svc.DB()
	createRawEvents(t, db)
	mat, err := materializer.NewDuckLakeMaterializer(ctx, db, zerolog.Nop())
	require.NoError(t, err)
	const cars, days, rows = 100, 20, 2_000_000
	for day := range days {
		_, err = db.ExecContext(ctx, fmt.Sprintf(`INSERT INTO lake.raw_events (subject, "time", type, id, source)
			SELECT 'did:dimo:car' || (i %% %d), TIMESTAMPTZ '2026-01-01 00:00:00Z' + INTERVAL %d DAY + INTERVAL (i // %d) SECOND, 'dimo.status', md5(i::VARCHAR), 'did:dimo:relay'
			FROM range(%d) t(i)`, cars, day, cars, rows/days))
		require.NoError(t, err)
	}
	_, err = db.ExecContext(ctx, "CREATE TEMP TABLE once AS "+duck.RawTypesRollupSelect("TRUE", false))
	require.ErrorContains(t, err, "max_temp_directory_size", "the lake is too small for this test")

	const erased = "did:dimo:car7"
	dinDeleteRaw(t, db, erased, nil)
	markErased(t, db, erased, nil, true)
	n, err := mat.WithRawTypesChunkRows(rows).EraseDue(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, n)

	require.NoError(t, mat.WithRawTypesChunkRows(rows/days).RecomputeRawTypesRollup(ctx))
	var subjects, events int
	require.NoError(t, db.QueryRowContext(ctx, "SELECT count(*), sum(count) FROM lake.raw_types_latest").Scan(&subjects, &events))
	assert.Equal(t, []int{cars - 1, rows / cars * (cars - 1)}, []int{subjects, events})
}
