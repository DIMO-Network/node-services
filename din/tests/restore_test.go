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

// The database goes back to an earlier moment while the bucket stays as it is. Every
// file that the catalog named at that moment must still be there for 72 hours,
// whatever has replaced it since, and an erased car's no longer than that.
func TestS3_RestoreToAnEarlierMoment(t *testing.T) {
	const bucket, erased = "din-restore", "did:erased"
	endpoint := s3test.Start(t, bucket)
	ctx := context.Background()
	open := func(dsn string) *lake.Lake {
		lk, err := lake.Open(ctx, lake.Config{
			CatalogDSN: dsn, DataPath: "s3://" + bucket + "/lake/",
			S3Region: s3test.Region, S3AccessKeyID: s3test.KeyID, S3SecretAccessKey: s3test.Secret, S3Endpoint: endpoint,
			Encrypted: true,
		})
		require.NoError(t, err)
		return lk
	}
	exec := func(lk *lake.Lake, q string) {
		t.Helper()
		_, err := lk.DB().ExecContext(ctx, q)
		require.NoError(t, err)
	}
	wait := func(lk *lake.Lake, hours int) {
		for _, column := range []string{"snapshot SET snapshot_time = snapshot_time", "files_scheduled_for_deletion SET schedule_start = schedule_start"} {
			exec(lk, fmt.Sprintf("UPDATE __ducklake_metadata_lake.ducklake_%s - INTERVAL %d HOUR", column, hours))
		}
	}
	write := func(lk *lake.Lake, hour int, subjects ...string) {
		w, err := lk.NewWriter(ctx, lake.RawTable)
		require.NoError(t, err)
		var bundle []cloudevent.StoredEvent
		for i := range 600 {
			bundle = append(bundle, cloudevent.StoredEvent{RawEvent: cloudevent.RawEvent{
				CloudEventHeader: cloudevent.CloudEventHeader{
					SpecVersion: cloudevent.SpecVersion, Type: "dimo.status", Source: "0xConn", Producer: "0xDev",
					Subject: subjects[i%len(subjects)], ID: fmt.Sprintf("evt-%d-%d", hour, i),
					Time: time.Date(2026, 6, 8, 0, 0, i, 0, time.UTC),
				},
				Data: []byte(`{"speed":1}`),
			}})
		}
		require.NoError(t, w.WriteBundle(ctx, bundle))
		require.NoError(t, w.Close())
	}
	read := func(lk *lake.Lake) (content string, err error) {
		err = lk.DB().QueryRowContext(ctx, `SELECT concat_ws(' ', (SELECT count(*) || '/' || sum(length(data)) FROM lake.raw_events),
			(SELECT count(*) || '/' || sum(hour) FROM lake.latest))`).Scan(&content)
		return content, err
	}

	dsn := pgtest.URL(t)
	lk := open(dsn)
	exec(lk, "CREATE TABLE lake.latest AS SELECT c AS car, 0 AS hour FROM range(5000) r(c)")
	const hours = 80
	type moment struct{ dsn, content string }
	saved := map[int]moment{}
	var withErased []string
	for hour := 1; hour <= hours; hour++ {
		wait(lk, 1)
		switch hour {
		case 2, 3:
			write(lk, hour, "did:1", erased)
		case 4:
			exec(lk, "DELETE FROM lake.raw_events WHERE subject = '"+erased+"'")
			var err error
			withErased, err = lk.RewriteTables(ctx, []string{lake.RawTable}, func() {})
			require.NoError(t, err)
			require.NotEmpty(t, withErased)
		default:
			write(lk, hour, "did:1", "did:2")
		}
		exec(lk, fmt.Sprintf("DELETE FROM lake.latest WHERE car %% 3 = %d", hour%3))
		exec(lk, fmt.Sprintf("INSERT INTO lake.latest SELECT c, %d FROM range(5000) r(c) WHERE c %% 3 = %d", hour, hour%3))
		require.NoError(t, lake.NewMaintainer(lk, lake.MaintConfig{}, zerolog.Nop()).Cycle(ctx))

		if ago := hours - hour; ago == 71 || ago == 24 || ago == 1 {
			content, err := read(lk)
			require.NoError(t, err)
			require.NoError(t, lk.Close())
			saved[ago] = moment{pgtest.Copy(t, dsn), content}
			lk = open(dsn)
		}
		if hour == 4+72+1 {
			gone, err := lk.FilesReleased(ctx, withErased, time.Now().Add(-73*time.Hour))
			require.NoError(t, err)
			assert.True(t, gone, "an erased car's files are gone after 72 hours")
		}
	}
	files := func() int {
		objects, err := newS3Client(t, endpoint, bucket).ListObjectsV2(ctx, "lake/")
		require.NoError(t, err)
		return len(objects)
	}
	maintain := func(lk *lake.Lake, orphans time.Duration) {
		t.Helper()
		require.NoError(t, lake.NewMaintainer(lk, lake.MaintConfig{OrphanRetention: orphans}, zerolog.Nop()).Cycle(ctx))
	}
	// Files that wait for their deletion may be older than any orphan.
	maintain(lk, time.Nanosecond)
	require.NoError(t, lk.Close())

	for _, ago := range []int{71, 24, 1} {
		m := saved[ago]
		restored := open(m.dsn)
		wait(restored, ago)
		check := func(when string) {
			t.Helper()
			content, err := read(restored)
			assert.NoError(t, err, "%d hours ago, %s", ago, when)
			assert.Equal(t, m.content, content, "%d hours ago, %s", ago, when)
		}
		check("at once")
		all := files()
		maintain(restored, 0)
		check("after a maintenance cycle")
		if ago == 1 { // the last one, because it deletes what the others need
			maintain(restored, time.Nanosecond)
			check("when what came later is swept")
			assert.Less(t, files(), all)
		}
		require.NoError(t, restored.Close())
	}
}
