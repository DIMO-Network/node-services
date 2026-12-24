package tests

import (
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/dq/internal/service/duck"
	"github.com/DIMO-Network/node-services/internal/s3test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A pod's role credentials last about an hour, dq runs for weeks: the lake must be
// readable and writable after they ran out. This is a role as EKS Pod Identity gives
// it. With a token file (IRSA) only the first step differs, where DuckDB trades the
// token for credentials: the relay's e2e test on the images has that.
func TestLake_OutlivesTheRolesCredentials(t *testing.T) {
	const lifetime, kmsKey = 3 * time.Second, "arn:aws:kms:eu-central-1:000000000000:key/1"
	role := s3test.StartRole(t, s3test.Start(t, "lake"), lifetime)
	for k, v := range role.PodIdentity() {
		t.Setenv(k, v)
	}
	svc, err := duck.NewService(duck.Config{
		DuckLakeEnabled: true, CatalogDSN: t.TempDir() + "/lake.ducklake", DataPath: "s3://lake/lake/",
		S3Enabled: true, S3AWSRegion: s3test.Region, S3Endpoint: role.Endpoint, S3KMSKeyID: kmsKey,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = svc.Close() })
	_, err = svc.DB().ExecContext(t.Context(), "CREATE TABLE lake.main.t AS SELECT range AS i FROM range(100000)")
	require.NoError(t, err)

	time.Sleep(lifetime)
	_, err = svc.DB().ExecContext(t.Context(), "INSERT INTO lake.main.t SELECT range FROM range(100000)")
	require.NoError(t, err)
	var n int
	require.NoError(t, svc.DB().QueryRowContext(t.Context(), "SELECT count(i) FROM lake.main.t WHERE i >= 0").Scan(&n))
	assert.Equal(t, 200000, n)
	assert.Greater(t, role.Issued(), 1)
	assert.Equal(t, []string{kmsKey}, slices.Collect(maps.Keys(role.KMSKeys())), "both files are under the node's key")
}
