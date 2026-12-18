// gcs_bearer_test.go proves din's keyless GCS lake path end to end: DuckDB's
// httpfs reaches the lake with a GCS bearer token only (no HMAC keys), the
// token is replaced before it is revoked, and a lake first written through
// s3:// keys is read back as gs:// with OVERRIDE_DATA_PATH. GCS is played by
// MinIO behind a proxy that accepts only the bearer tokens the test allows.
package tests

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DIMO-Network/cloudevent"
	"github.com/DIMO-Network/node-services/din/internal/lake"
	"github.com/DIMO-Network/node-services/internal/gcsauth/gcsauthtest"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func gcsBundle(prefix string, n int, base time.Time) []cloudevent.StoredEvent {
	out := make([]cloudevent.StoredEvent, 0, n)
	for i := range n {
		out = append(out, cloudevent.StoredEvent{RawEvent: cloudevent.RawEvent{
			CloudEventHeader: cloudevent.CloudEventHeader{
				SpecVersion: cloudevent.SpecVersion,
				Type:        "dimo.status",
				Subject:     fmt.Sprintf("did:erc721:137:0xVeh:%d", i%64),
				Source:      "0xConn", Producer: "0xDev",
				ID:   fmt.Sprintf("%s-%05d", prefix, i),
				Time: base.Add(time.Duration(i) * time.Second),
			},
			Data: json.RawMessage(`{"v":1}`),
		}})
	}
	return out
}

func writeAndFlush(t *testing.T, lk *lake.Lake, events []cloudevent.StoredEvent) {
	t.Helper()
	ctx := context.Background()
	w, err := lk.NewWriter(ctx, lake.RawTable)
	require.NoError(t, err)
	require.NoError(t, w.WriteBundle(ctx, events))
	require.NoError(t, w.Close())
	require.NoError(t, lake.NewMaintainer(lk, lake.MaintConfig{}, zerolog.Nop()).Cycle(ctx))
}

func countRaw(t *testing.T, lk *lake.Lake) int {
	t.Helper()
	var n int
	// count(DISTINCT id) reads the files; DuckLake answers count(*) from stats.
	require.NoError(t, lk.DB().QueryRowContext(context.Background(), "SELECT count(DISTINCT id) FROM lake.raw_events").Scan(&n))
	return n
}

func TestGCSBearer_LakeKeylessMigrationAndRotation(t *testing.T) {
	endpoint := gcsauthtest.StartMinIO(t)
	const bucket = "din-gcs"
	gcsauthtest.CreateBucket(t, endpoint, bucket)
	proxy := gcsauthtest.StartProxy(t, endpoint)
	ctx := context.Background()
	catalog := filepath.Join(t.TempDir(), "meta.ducklake")
	base := time.Date(2026, 6, 8, 0, 0, 0, 0, time.UTC)

	// 1. The lake as GCP nodes run it today: s3:// URLs signed with keys.
	keyID, secret, region := gcsauthtest.MinIOKeys()
	old, err := lake.Open(ctx, lake.Config{
		CatalogDSN: catalog, DataPath: "s3://" + bucket + "/lake/",
		S3Region: region, S3AccessKeyID: keyID, S3SecretAccessKey: secret, S3Endpoint: endpoint,
	})
	require.NoError(t, err)
	writeAndFlush(t, old, gcsBundle("old", 3000, base))
	require.Equal(t, 3000, countRaw(t, old))
	require.NoError(t, old.Close())

	tokens := gcsauthtest.NewTokens("tok-1")
	proxy.Allow("tok-1")
	gcsCfg := lake.Config{
		CatalogDSN: catalog, DataPath: "gs://" + bucket + "/lake/",
		GCSTokenSource: tokens, GCSEndpoint: proxy.URL, GCSRefreshInterval: 50 * time.Millisecond,
	}

	// 2. Without the override DuckLake refuses the new scheme for the old path.
	_, err = lake.Open(ctx, gcsCfg)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "OVERRIDE_DATA_PATH")

	// 3. With it, the old files read back over bearer auth alone.
	gcsCfg.OverrideDataPath = true
	lk, err := lake.Open(ctx, gcsCfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = lk.Close() })
	assert.Equal(t, 3000, countRaw(t, lk), "files written under s3:// read back as gs://")

	// 4. Writes, compaction and listing all go through the bearer path.
	writeAndFlush(t, lk, gcsBundle("new1", 2000, base.Add(24*time.Hour)))
	assert.Equal(t, 5000, countRaw(t, lk))
	var globbed int
	require.NoError(t, lk.DB().QueryRowContext(ctx,
		"SELECT count(*) FROM read_parquet('gs://"+bucket+"/lake/**/*.parquet')").Scan(&globbed))
	assert.Positive(t, globbed, "glob (list) + read through the bearer path")
	assert.Positive(t, proxy.Seen("PUT")+proxy.Seen("POST"), "parquet uploads went through the proxy")
	assert.Positive(t, proxy.Seen("GET"), "reads went through the proxy")

	// 5. The token rotates and the old one is revoked: the refresher must have
	// replaced the secret, so nothing is refused.
	tokens.Set("tok-2")
	proxy.Allow("tok-2")
	time.Sleep(300 * time.Millisecond)
	proxy.Revoke("tok-1")
	deniedBefore := proxy.Denied()
	writeAndFlush(t, lk, gcsBundle("new2", 2000, base.Add(48*time.Hour)))
	assert.Equal(t, 7000, countRaw(t, lk))
	assert.Equal(t, deniedBefore, proxy.Denied(), "no request used the revoked token")

	// 6. Auth is really enforced: with every token revoked, a fresh listing fails.
	proxy.Revoke("tok-2")
	err = lk.DB().QueryRowContext(ctx,
		"SELECT count(*) FROM read_parquet('gs://"+bucket+"/lake/**/*.parquet')").Scan(&globbed)
	require.Error(t, err)
	assert.Greater(t, proxy.Denied(), deniedBefore)
	assert.NotContains(t, err.Error(), "tok-", "errors never carry a token")

	// The objects are where the old s3:// layout put them.
	out, err := gcsauthtest.S3Client(endpoint).ListObjectsV2(ctx, &s3.ListObjectsV2Input{
		Bucket: aws.String(bucket), Prefix: aws.String("lake/"),
	})
	require.NoError(t, err)
	var parquet int
	for _, o := range out.Contents {
		if strings.HasSuffix(aws.ToString(o.Key), ".parquet") {
			parquet++
		}
	}
	assert.Positive(t, parquet)
}
