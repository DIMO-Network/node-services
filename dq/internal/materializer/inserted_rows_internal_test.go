package materializer

import (
	"context"
	"fmt"
	"math/rand/v2"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The rows a range of snapshots added are the same as in the feed of all changes,
// whatever was deleted, merged or written anew in it, and are read without the files
// that a DELETE touched.
func TestInsertedRows(t *testing.T) {
	ctx := context.Background()
	db := newInternalLake(t)
	do := func(q string, args ...any) {
		t.Helper()
		_, err := db.ExecContext(ctx, q, args...)
		require.NoError(t, err)
	}
	snapshot := func() (id int64) {
		t.Helper()
		require.NoError(t, db.QueryRowContext(ctx, "SELECT max(snapshot_id) FROM lake.snapshots()").Scan(&id))
		return id
	}
	do("CREATE TABLE lake.main.feed (subject VARCHAR, id BIGINT)")
	do("ALTER TABLE lake.main.feed SET PARTITIONED BY (subject)")
	first, id := snapshot()+1, 0
	insert := func(n int) {
		do(fmt.Sprintf("INSERT INTO lake.main.feed SELECT 'car' || (i %% 5), %d + i FROM range(%d) t(i)", id, n))
		id += n
	}
	insert(20)
	r := rand.New(rand.NewPCG(1, 2))
	for range 40 {
		switch k := r.IntN(10); {
		case k < 6:
			insert(1 + r.IntN(40))
		case k < 8:
			do("DELETE FROM lake.main.feed WHERE subject = ? AND id % 3 = ?", fmt.Sprintf("car%d", r.IntN(5)), r.IntN(3))
		case k < 9:
			do("CALL ducklake_merge_adjacent_files('lake', 'feed')")
		default:
			do("CALL ducklake_rewrite_data_files('lake', 'feed', delete_threshold => 0.0)")
		}
		from := first + r.Int64N(snapshot()-first+1)
		to := from + r.Int64N(snapshot()-from+1)
		read := func(rows string) (ids string) {
			t.Helper()
			require.NoError(t, db.QueryRowContext(ctx, "SELECT coalesce(string_agg(subject || ' ' || id, ',' ORDER BY id), '') FROM "+rows).Scan(&ids))
			return ids
		}
		want := read(fmt.Sprintf("ducklake_table_changes('lake', 'main', 'feed', %d, %d) WHERE change_type = 'insert'", from, to))
		require.Equal(t, want, read(insertedRows("feed", from, to)), "snapshots %d to %d", from, to)
	}

	for range 10 {
		insert(5000)
	}
	from := snapshot() + 1
	do("DELETE FROM lake.main.feed WHERE id % 1000 = 7")
	insert(1)
	assert.LessOrEqual(t, maxFilesRead(t, db, "SELECT * FROM "+insertedRows("feed", from, snapshot())), 1)
}
