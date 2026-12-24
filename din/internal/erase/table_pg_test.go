package erase

import (
	"context"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/din/internal/lake"
	"github.com/DIMO-Network/node-services/internal/pgtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestTable_Postgres runs the erasure table through the prod transport: meta
// attached to the catalog Postgres via DuckDB's postgres extension.
func TestTable_Postgres(t *testing.T) {
	ctx := context.Background()
	l, err := lake.Open(ctx, lake.Config{CatalogDSN: pgtest.URL(t), DataPath: t.TempDir()})
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	db := l.DB()
	require.NoError(t, EnsureTables(ctx, db))
	subj := "did:dimo:pgtest-" + t.Name()

	from := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	conf := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	require.NoError(t, Save(ctx, db, Erasure{Subject: subj, From: &from, ConfirmedAt: conf}))
	done := conf.Add(time.Hour)
	require.NoError(t, Save(ctx, db, Erasure{Subject: subj, From: &from, ConfirmedAt: conf, WALDoneAt: &done}))

	got, err := Pending(ctx, db)
	require.NoError(t, err)
	var found *Erasure
	for i := range got {
		if got[i].Subject == subj {
			found = &got[i]
		}
	}
	require.NotNil(t, found)
	assert.True(t, from.Equal(*found.From))
	assert.True(t, done.Equal(*found.WALDoneAt))
	assert.Nil(t, found.LakeDoneAt)
}
