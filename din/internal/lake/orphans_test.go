package lake

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DIMO-Network/cloudevent"
	"github.com/DIMO-Network/node-services/internal/pgtest"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// writeEvents writes n events in one bundle.
func writeEvents(t *testing.T, l *Lake, n int) {
	t.Helper()
	w, err := l.NewWriter(t.Context(), RawTable)
	require.NoError(t, err)
	at := time.Date(2026, 6, 8, 0, 0, 0, 0, time.UTC)
	var bundle []cloudevent.StoredEvent
	for i := range n {
		bundle = append(bundle, testEvent(fmt.Sprintf("evt-%05d", i), "dimo.status", fmt.Sprintf("did:%d", i%64), at.Add(time.Duration(i)*time.Second)))
	}
	require.NoError(t, w.WriteBundle(t.Context(), bundle))
	require.NoError(t, w.Close())
}

// ageFiles makes every file in dir as old as age.
func ageFiles(t *testing.T, dir string, age time.Duration) {
	t.Helper()
	at := time.Now().Add(-age)
	require.NoError(t, filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		return os.Chtimes(p, at, at)
	}))
}

func countEvents(ctx context.Context, l *Lake) (n int, err error) {
	err = l.DB().QueryRowContext(ctx, `SELECT count(*) FROM lake.raw_events WHERE length(data) >= 0`).Scan(&n)
	return n, err
}

// A database that was lost and made anew knows none of the files in the data path.
// Maintenance leaves them alone, so that the old database can still be put back.
func TestMaintainer_KeepsFilesOlderThanTheCatalog(t *testing.T) {
	const day = 24 * time.Hour
	for name, catalog := range map[string]func(t *testing.T) string{
		"duckdb":   func(t *testing.T) string { return filepath.Join(t.TempDir(), "meta.ducklake") },
		"postgres": pgtest.URL,
	} {
		t.Run(name, func(t *testing.T) {
			ctx, dataPath := t.Context(), filepath.Join(t.TempDir(), "data")
			before, after := catalog(t), catalog(t)
			open := func(dsn string) *Lake {
				l, err := Open(ctx, Config{CatalogDSN: dsn, DataPath: dataPath, Encrypted: true})
				require.NoError(t, err)
				t.Cleanup(func() { _ = l.Close() })
				return l
			}
			l := open(before)
			writeEvents(t, l, 3000)
			require.NoError(t, l.Close())
			ageFiles(t, dataPath, 8*day)
			old := countParquetFiles(t, dataPath)
			require.Positive(t, old)

			l = open(after)
			var logged bytes.Buffer
			cycle := func(cfg MaintConfig) int {
				t.Helper()
				logged.Reset()
				require.NoError(t, NewMaintainer(l, cfg, zerolog.New(&logged)).Cycle(ctx))
				return countParquetFiles(t, dataPath)
			}
			assert.Equal(t, old, cycle(MaintConfig{}))
			assert.Equal(t, 1.0, testutil.ToFloat64(maintOrphansHeld))
			assert.Contains(t, logged.String(), "that are older than it")

			cycle(MaintConfig{OrphanRetention: -time.Second})
			assert.Zero(t, testutil.ToFloat64(maintOrphansHeld), "somebody froze the sweep, so nobody needs telling")

			// The new lake lives beside the old files, and holds back for as long as they
			// are there.
			writeEvents(t, l, 3000)
			stray := filepath.Join(dataPath, "main", "raw_events", "ducklake-stray.parquet")
			require.NoError(t, os.WriteFile(stray, []byte("x"), 0o644))
			assert.Greater(t, cycle(MaintConfig{OrphanRetention: time.Nanosecond}), old)
			assert.FileExists(t, stray)
			n, err := countEvents(ctx, l)
			require.NoError(t, err)
			assert.Equal(t, 3000, n)

			// The old database is back.
			l = open(before)
			n, err = countEvents(ctx, l)
			require.NoError(t, err)
			assert.Equal(t, 3000, n)

			// Somebody decides that the old files may go. That holds for the catalog they
			// named, and not for one that is made later.
			l = open(after)
			id, _, err := l.catalogBirth(ctx)
			require.NoError(t, err)
			assert.Contains(t, logged.String(), id)
			assert.Greater(t, cycle(MaintConfig{SweepOlderFiles: "01a2a9c0-251d-7e10-8fbf-c81b166799eb"}), old)
			with := countParquetFiles(t, dataPath)
			assert.Equal(t, with-old, cycle(MaintConfig{SweepOlderFiles: id}), "all of the old ones, and none else")
			assert.Zero(t, testutil.ToFloat64(maintOrphansHeld))
			n, err = countEvents(ctx, l)
			require.NoError(t, err)
			assert.Equal(t, 3000, n)
			cycle(MaintConfig{OrphanRetention: time.Nanosecond})
			assert.NoFileExists(t, stray, "nothing older is left, so the sweep goes on by itself")
		})
	}
}

// A lake that is well is swept, however old it is and whichever DuckLake version made it.
func TestMaintainer_SweepsALakeThatIsWell(t *testing.T) {
	const day = 24 * time.Hour
	l, dataPath := openTestLake(t)
	ctx := t.Context()
	writeEvents(t, l, 3000)
	m := NewMaintainer(l, MaintConfig{SnapshotKeep: time.Nanosecond}, zerolog.Nop())
	require.NoError(t, m.Cycle(ctx)) // the snapshots of its first days are gone

	// Made a year ago, by a version that gave schemas a random id.
	made := time.Now().Add(-365 * day).Truncate(time.Millisecond)
	ms := fmt.Sprintf("%012x", made.UnixMilli())
	for _, q := range []string{
		"UPDATE __ducklake_metadata_lake.ducklake_schema SET schema_uuid = '963bc6b2-4131-40c4-b0cf-5c18686a1422'",
		fmt.Sprintf("UPDATE __ducklake_metadata_lake.ducklake_table SET table_uuid = '%s-%s-7e10-8fbf-c81b166799eb'", ms[:8], ms[8:]),
	} {
		_, err := l.DB().ExecContext(ctx, q)
		require.NoError(t, err)
	}
	_, birth, err := l.catalogBirth(ctx)
	require.NoError(t, err)
	assert.WithinDuration(t, made, birth, 0)

	stray := filepath.Join(dataPath, "main", "raw_events", "ducklake-stray.parquet")
	require.NoError(t, os.WriteFile(stray, []byte("x"), 0o644))
	files := countParquetFiles(t, dataPath)
	ageFiles(t, dataPath, 8*day)
	m.now = func() time.Time { return time.Now().Add(day) } // the next sweep
	require.NoError(t, m.Cycle(ctx))
	assert.Equal(t, files-1, countParquetFiles(t, dataPath))
	assert.NoFileExists(t, stray)
	assert.Zero(t, testutil.ToFloat64(maintOrphansHeld))
}

// The sweep lists the whole bucket, so it runs once a day. A day begins with a sweep that
// went through: not with one that failed, and not with a cycle in which it was held.
func TestMaintainer_SweepsOnceADay(t *testing.T) {
	l, dataPath := openTestLake(t)
	ctx, now := t.Context(), time.Now()
	writeEvents(t, l, 10)
	m := NewMaintainer(l, MaintConfig{OrphanRetention: time.Nanosecond}, zerolog.Nop())
	m.now = func() time.Time { return now }
	dir := filepath.Join(dataPath, "strays")
	stray := filepath.Join(dir, "stray.parquet")
	put := func() {
		t.Helper()
		require.NoError(t, os.MkdirAll(dir, 0o755))
		require.NoError(t, os.WriteFile(stray, []byte("x"), 0o644))
	}

	put()
	require.NoError(t, m.Cycle(ctx))
	assert.NoFileExists(t, stray, "the first cycle after a start sweeps")
	put()
	for range 2 {
		now = now.Add(11 * time.Hour)
		require.NoError(t, m.Cycle(ctx))
		assert.FileExists(t, stray)
	}

	now = now.Add(3 * time.Hour)
	require.NoError(t, os.Chmod(dir, 0o555))
	require.Error(t, m.Cycle(ctx), "the file can't be deleted")
	require.NoError(t, os.Chmod(dir, 0o755))
	require.NoError(t, m.Cycle(ctx))
	assert.NoFileExists(t, stray, "tried again in the next cycle")

	// Another catalog takes the place of this one while din runs, and the files are
	// older than it.
	now = now.Add(25 * time.Hour)
	put()
	setIDs := func(at time.Time) {
		t.Helper()
		ms := fmt.Sprintf("%012x", at.UnixMilli())
		for _, q := range []string{"schema SET schema_uuid", "table SET table_uuid"} {
			_, err := l.DB().ExecContext(ctx, fmt.Sprintf("UPDATE __ducklake_metadata_lake.ducklake_%s = '%s-%s-7e10-8fbf-c81b166799eb'", q, ms[:8], ms[8:]))
			require.NoError(t, err)
		}
	}
	setIDs(time.Now().Add(time.Hour))
	for range 2 {
		require.NoError(t, m.Cycle(ctx))
		assert.FileExists(t, stray)
		assert.Equal(t, 1.0, testutil.ToFloat64(maintOrphansHeld))
	}
	setIDs(time.Now().Add(-time.Hour))
	require.NoError(t, m.Cycle(ctx))
	assert.NoFileExists(t, stray)
	assert.Zero(t, testutil.ToFloat64(maintOrphansHeld))

	// Held between two sweeps too.
	setIDs(time.Now().Add(2 * time.Hour))
	require.NoError(t, m.Cycle(ctx))
	assert.Zero(t, testutil.ToFloat64(maintOrphansHeld), "nothing is older")
	put()
	setIDs(time.Now().Add(3 * time.Hour))
	require.NoError(t, m.Cycle(ctx))
	assert.Equal(t, 1.0, testutil.ToFloat64(maintOrphansHeld))
}

// The age of a catalog is read from ids that DuckLake makes, so a new version must go on
// putting the time into them. Without it nothing is swept.
func TestCatalogBirth(t *testing.T) {
	ctx, before := t.Context(), time.Now().Truncate(time.Millisecond)
	l, dataPath := openTestLake(t)
	id, birth, err := l.catalogBirth(ctx)
	require.NoError(t, err)
	assert.Len(t, id, 36)
	assert.False(t, birth.Before(before), birth)
	assert.False(t, birth.After(time.Now()), birth)

	// The storage's clock may be a little behind: that file is this lake's own.
	stray := filepath.Join(dataPath, "stray.parquet")
	require.NoError(t, os.MkdirAll(dataPath, 0o755))
	require.NoError(t, os.WriteFile(stray, []byte("x"), 0o644))
	ageFiles(t, dataPath, 10*time.Second)
	var logged strings.Builder
	cycle := func() {
		logged.Reset()
		require.NoError(t, NewMaintainer(l, MaintConfig{OrphanRetention: time.Nanosecond}, zerolog.New(&logged)).Cycle(ctx))
	}
	cycle()
	assert.NoFileExists(t, stray)

	for _, q := range []string{"schema SET schema_uuid", "table SET table_uuid"} {
		_, err := l.DB().ExecContext(ctx, "UPDATE __ducklake_metadata_lake.ducklake_"+q+" = '963bc6b2-4131-40c4-b0cf-5c18686a1422'")
		require.NoError(t, err)
	}
	require.NoError(t, os.WriteFile(stray, []byte("x"), 0o644))
	cycle()
	assert.FileExists(t, stray)
	assert.Equal(t, 1.0, testutil.ToFloat64(maintOrphansHeld))
	assert.Contains(t, logged.String(), "no id with a time")
}
