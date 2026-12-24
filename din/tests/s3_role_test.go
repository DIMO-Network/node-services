package tests

import (
	"fmt"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/DIMO-Network/cloudevent"
	"github.com/DIMO-Network/node-services/din/internal/lake"
	"github.com/DIMO-Network/node-services/internal/s3test"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const roleKMSKey = "arn:aws:kms:eu-central-1:000000000000:key/1"

// openRoleLake opens a lake on S3 with nothing but a role whose credentials last
// for lifetime.
func openRoleLake(t *testing.T, lifetime, refresh time.Duration) (*lake.Lake, *s3test.Role) {
	t.Helper()
	role := s3test.StartRole(t, s3test.Start(t, "lake"), lifetime)
	for k, v := range role.PodIdentity() {
		t.Setenv(k, v)
	}
	lk, err := lake.Open(t.Context(), lake.Config{
		CatalogDSN: t.TempDir() + "/lake.ducklake", DataPath: "s3://lake/lake/",
		S3Region: s3test.Region, S3Endpoint: role.Endpoint, S3RefreshInterval: refresh, S3KMSKeyID: roleKMSKey,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = lk.Close() })
	return lk, role
}

func roleEvents(batch string) []cloudevent.StoredEvent {
	events := make([]cloudevent.StoredEvent, 3000)
	for i := range events {
		events[i].RawEvent = cloudevent.RawEvent{CloudEventHeader: cloudevent.CloudEventHeader{
			SpecVersion: cloudevent.SpecVersion, Type: cloudevent.TypeStatus, Subject: carDID(i % 64), Source: "s", Producer: "p",
			ID: fmt.Sprintf("%s-%d", batch, i), Time: time.Date(2026, 6, 8, 0, 0, i, 0, time.UTC),
		}, Data: []byte(`{"v":1}`)}
	}
	return events
}

// A pod's role credentials last about an hour, din runs for weeks: it must still
// write, compact and read the lake after they ran out, under the node's KMS key as
// before. This is a role as EKS Pod Identity gives it. With a token file (IRSA) only
// the first step differs, where DuckDB trades the token for credentials: the relay's
// e2e test on the images has that.
func TestLake_OutlivesTheRolesCredentials(t *testing.T) {
	const lifetime = 3 * time.Second
	for _, tc := range []struct {
		name    string
		refresh time.Duration
		outage  bool // of the service that hands them out, at the first renewals
		refused bool
	}{
		{"renewed before they end", time.Second, false, false},
		{"renewed after failures", 500 * time.Millisecond, true, false},
		{"renewed once S3 refuses them", time.Hour, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lk, role := openRoleLake(t, lifetime, tc.refresh)
			w, err := lk.NewWriter(t.Context(), lake.RawTable)
			require.NoError(t, err)
			t.Cleanup(func() { _ = w.Close() })
			write := func(batch string) {
				t.Helper()
				require.NoError(t, w.WriteBundle(t.Context(), roleEvents(batch)))
				require.NoError(t, lake.NewMaintainer(lk, lake.MaintConfig{}, zerolog.Nop()).Cycle(t.Context()))
			}
			write("a")
			if tc.outage {
				role.Withhold(true)
				time.Sleep(1200 * time.Millisecond)
				role.Withhold(false)
			}
			time.Sleep(lifetime + 500*time.Millisecond)
			write("b")
			var n int
			require.NoError(t, lk.DB().QueryRowContext(t.Context(), "SELECT count(id) FROM lake.raw_events").Scan(&n))
			assert.Equal(t, 6000, n)
			assert.Equal(t, tc.refused, role.Refused() > 0, "S3 refused %d requests", role.Refused())
			assert.Equal(t, []string{roleKMSKey}, slices.Collect(maps.Keys(role.KMSKeys())), "every file is under the node's key")
		})
	}
}

// The erasure takes a car's files for gone once the catalog no longer names them.
// So a file that S3 wouldn't delete must stay named until it is deleted.
func TestLake_KeepsTheNameOfAFileThatS3WouldNotDelete(t *testing.T) {
	lk, role := openRoleLake(t, time.Minute, time.Hour)
	w, err := lk.NewWriter(t.Context(), lake.RawTable)
	require.NoError(t, err)
	t.Cleanup(func() { _ = w.Close() })
	require.NoError(t, w.WriteBundle(t.Context(), roleEvents("a")))
	_, err = lk.DeleteSubjectRows(t.Context(), carDID(1), nil, nil)
	require.NoError(t, err)
	replaced, err := lk.RewriteTables(t.Context(), lake.EraseTables, func() {})
	require.NoError(t, err)
	require.NotEmpty(t, replaced)
	_, err = lk.DB().ExecContext(t.Context(), "CALL ducklake_expire_snapshots('lake', older_than => now())")
	require.NoError(t, err)

	const cleanup = "CALL ducklake_cleanup_old_files('lake', cleanup_all => true)"
	role.Revoke(true)
	_, cleanupErr := lk.DB().ExecContext(t.Context(), cleanup)
	released, err := lk.FilesReleased(t.Context(), replaced, time.Now())
	require.NoError(t, err)
	assert.False(t, released, "the files are still in the bucket; cleanup said: %v", cleanupErr)

	role.Revoke(false)
	_, err = lk.DB().ExecContext(t.Context(), cleanup)
	require.NoError(t, err)
	released, err = lk.FilesReleased(t.Context(), replaced, time.Now())
	require.NoError(t, err)
	assert.True(t, released)
	out, err := s3test.Client(role.Backend).ListObjectsV2(t.Context(), &s3.ListObjectsV2Input{Bucket: aws.String("lake")})
	require.NoError(t, err)
	for _, o := range out.Contents {
		for _, p := range replaced {
			assert.NotEqual(t, p, "s3://lake/"+aws.ToString(o.Key))
		}
	}
}
