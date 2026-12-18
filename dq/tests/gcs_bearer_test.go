// gcs_bearer_test.go proves dq's keyless GCS lake path: every pooled DuckDB
// connection gets the current GCS bearer token (no HMAC keys), the writer and
// the read-only fleet both reach a gs:// lake, a rotated token replaces the
// revoked one, and a lake created under s3:// reads back as gs:// with
// OVERRIDE_DATA_PATH. GCS is played by MinIO behind a proxy that accepts only
// the bearer tokens the test allows (internal/gcsauth/gcsauthtest).
package tests

import (
	"context"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/dq/internal/service/duck"
	"github.com/DIMO-Network/node-services/internal/gcsauth/gcsauthtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGCSBearer_DQLakeKeyless(t *testing.T) {
	endpoint := gcsauthtest.StartMinIO(t)
	const bucket = "dq-gcs"
	gcsauthtest.CreateBucket(t, endpoint, bucket)
	proxy := gcsauthtest.StartProxy(t, endpoint)
	ctx := context.Background()
	dir := t.TempDir()
	catalog := dir + "/catalog.ducklake"

	// A lake created the old way: s3:// with keys.
	keyID, secret, region := gcsauthtest.MinIOKeys()
	old, err := duck.NewService(duck.Config{
		DuckLakeEnabled: true, CatalogDSN: catalog, DataPath: "s3://" + bucket + "/lake/",
		S3Enabled: true, S3AWSRegion: region, S3AWSAccessKeyID: keyID, S3AWSSecretAccessKey: secret, S3Endpoint: endpoint,
	})
	require.NoError(t, err)
	_, err = old.DB().ExecContext(ctx, "CREATE TABLE lake.t AS SELECT range AS i FROM range(200000)")
	require.NoError(t, err)
	require.NoError(t, old.Close())

	tokens := gcsauthtest.NewTokens("tok-1")
	proxy.Allow("tok-1")
	cfg := duck.Config{
		DuckLakeEnabled: true, CatalogDSN: catalog, DataPath: "gs://" + bucket + "/lake/",
		OverrideDataPath: true, S3Enabled: true, MaxConns: 4,
		GCSTokenSource: tokens, GCSEndpoint: proxy.URL, GCSRefreshInterval: 50 * time.Millisecond,
		// Connections are recycled fast so the pool mints new ones after rotation.
		ConnMaxLifetime: 100 * time.Millisecond,
	}
	w, err := duck.NewService(cfg)
	require.NoError(t, err)
	defer w.Close() //nolint:errcheck

	// sum, not count: DuckLake answers count(*) from catalog stats alone.
	var n int64
	require.NoError(t, w.DB().QueryRowContext(ctx, "SELECT sum(i) FROM lake.t").Scan(&n))
	assert.Equal(t, int64(199999*200000/2), n, "an s3:// lake reads back as gs://")
	assert.Positive(t, proxy.Seen("GET"), "the old files were read through the bearer path")
	_, err = w.DB().ExecContext(ctx, "INSERT INTO lake.t SELECT range FROM range(200000, 300000)")
	require.NoError(t, err)
	require.NoError(t, w.DB().QueryRowContext(ctx, "SELECT count(*) FROM lake.t").Scan(&n))
	assert.Equal(t, int64(300000), n)
	assert.Positive(t, proxy.Seen("GET"))
	assert.Positive(t, proxy.Seen("PUT")+proxy.Seen("POST"))

	// Rotate and revoke: the refresher and freshly minted connections carry
	// the new token; nothing is refused.
	tokens.Set("tok-2")
	proxy.Allow("tok-2")
	time.Sleep(300 * time.Millisecond)
	proxy.Revoke("tok-1")
	denied := proxy.Denied()
	for range 5 {
		require.NoError(t, w.DB().QueryRowContext(ctx, "SELECT sum(i) FROM lake.t").Scan(&n))
		time.Sleep(60 * time.Millisecond)
	}
	assert.Equal(t, denied, proxy.Denied(), "no request used the revoked token")

	// The read-only fleet's attach works on the same lake.
	ro := cfg
	ro.ReadOnly = true
	r, err := duck.NewService(ro)
	require.NoError(t, err)
	defer r.Close() //nolint:errcheck
	require.NoError(t, r.DB().QueryRowContext(ctx, "SELECT sum(i) FROM lake.t").Scan(&n))
	assert.Equal(t, int64(299999*300000/2), n)

	// With every token revoked a fresh glob is refused: auth is enforced.
	proxy.Revoke("tok-2")
	err = r.DB().QueryRowContext(ctx, "SELECT count(*) FROM read_parquet('gs://"+bucket+"/lake/**/*.parquet')").Scan(&n)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "tok-")
}
