package tests

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/DIMO-Network/cloudevent"
	"github.com/DIMO-Network/node-services/din/internal/lake"
	"github.com/DIMO-Network/node-services/internal/pgtest"
	"github.com/DIMO-Network/node-services/internal/s3test"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The catalog's database is lost and made anew, on a bucket that holds the lake. The
// bucket keeps every file of it, so the old database can be put back.
func TestS3_LostCatalog(t *testing.T) {
	const bucket = "din-lost"
	endpoint := s3test.Start(t, bucket)
	ctx := context.Background()
	open := func(dsn string) *lake.Lake {
		lk, err := lake.Open(ctx, lake.Config{
			CatalogDSN:        dsn,
			DataPath:          "s3://" + bucket + "/lake/",
			S3Region:          s3test.Region,
			S3AccessKeyID:     s3test.KeyID,
			S3SecretAccessKey: s3test.Secret,
			S3Endpoint:        endpoint,
			Encrypted:         true,
		})
		require.NoError(t, err)
		t.Cleanup(func() { _ = lk.Close() })
		return lk
	}
	write := func(lk *lake.Lake) {
		w, err := lk.NewWriter(ctx, lake.RawTable)
		require.NoError(t, err)
		var bundle []cloudevent.StoredEvent
		for i := range 3000 {
			bundle = append(bundle, cloudevent.StoredEvent{RawEvent: cloudevent.RawEvent{
				CloudEventHeader: cloudevent.CloudEventHeader{
					SpecVersion: cloudevent.SpecVersion, Type: "dimo.status", Source: "0xConn", Producer: "0xDev",
					Subject: fmt.Sprintf("did:%d", i%64), ID: fmt.Sprintf("evt-%05d", i),
					Time: time.Date(2026, 6, 8, 0, 0, i, 0, time.UTC),
				},
				Data: []byte(`{"speed":1}`),
			}})
		}
		require.NoError(t, w.WriteBundle(ctx, bundle))
		require.NoError(t, w.Close())
	}
	events := func(lk *lake.Lake) (n int) {
		require.NoError(t, lk.DB().QueryRowContext(ctx, "SELECT count(*) FROM lake.raw_events WHERE length(data) > 0").Scan(&n))
		return n
	}
	files := func() int {
		objects, err := newS3Client(t, endpoint, bucket).ListObjectsV2(ctx, "lake/")
		require.NoError(t, err)
		return len(objects)
	}

	before, after := pgtest.URL(t), pgtest.URL(t)
	write(open(before))
	old := files()
	require.Positive(t, old)

	lk := open(after)
	// The old files can't be made older than they are, so the new catalog is made younger.
	id := fmt.Sprintf("%012x", time.Now().Add(10*time.Minute).UnixMilli())
	for _, column := range []string{"schema SET schema_uuid", "table SET table_uuid"} {
		_, err := lk.DB().ExecContext(ctx, fmt.Sprintf("UPDATE __ducklake_metadata_lake.ducklake_%s = '%s-%s-7e10-8fbf-c81b166799eb'", column, id[:8], id[8:]))
		require.NoError(t, err)
	}
	time.Sleep(1100 * time.Millisecond) // S3 counts in seconds
	m := lake.NewMaintainer(lk, lake.MaintConfig{OrphanRetention: time.Nanosecond}, zerolog.Nop())
	require.NoError(t, m.Cycle(ctx))
	assert.Equal(t, old, files())
	write(lk)
	assert.Equal(t, 3000, events(lk))
	assert.Equal(t, 3000, events(open(before)))
}
