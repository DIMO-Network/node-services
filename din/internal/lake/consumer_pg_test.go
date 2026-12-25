package lake

import (
	"context"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/internal/pgtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestConsumerProgress_Postgres exercises the prod transport that the
// file-catalog tests can't: the `meta` database attached directly to the
// catalog Postgres, with the progress table created and upserted through
// DuckDB's postgres extension.
func TestConsumerProgress_Postgres(t *testing.T) {
	dsn := pgtest.URL(t)
	ctx := context.Background()
	l, err := Open(ctx, Config{CatalogDSN: dsn, DataPath: t.TempDir()})
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })

	const a, b = "slow", "fast"
	require.NoError(t, l.RecordConsumerProgress(ctx, a, 100))
	require.NoError(t, l.RecordConsumerProgress(ctx, b, 250))

	floor, ok, err := l.ConsumerFloor(ctx, time.Hour)
	require.NoError(t, err)
	require.True(t, ok)
	assert.Equal(t, int64(100), floor, "floor is the slowest consumer, read back through Postgres")

	// Upsert advances the slow one; floor follows.
	require.NoError(t, l.RecordConsumerProgress(ctx, a, 300))
	floor, _, err = l.ConsumerFloor(ctx, time.Hour)
	require.NoError(t, err)
	assert.Equal(t, int64(250), floor)
}
