// gcs_bearer_test.go proves din's keyless GCS lake path end to end: DuckDB's
// httpfs reaches the lake with a GCS bearer token only (no HMAC keys), the
// token is replaced before it is revoked, and a lake first written through
// s3:// keys is read back as gs:// with OVERRIDE_DATA_PATH. GCS is played by
// an S3 server behind a proxy that accepts only the bearer tokens the test allows.
package tests

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DIMO-Network/cloudevent"
	"github.com/DIMO-Network/node-services/din/internal/lake"
	"github.com/DIMO-Network/node-services/internal/gcsauth/gcsauthtest"
	"github.com/DIMO-Network/node-services/internal/s3test"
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
	const bucket = "din-gcs"
	endpoint := s3test.Start(t, bucket)
	proxy := gcsauthtest.StartProxy(t, endpoint)
	ctx := context.Background()
	catalog := filepath.Join(t.TempDir(), "meta.ducklake")
	base := time.Date(2026, 6, 8, 0, 0, 0, 0, time.UTC)

	// 1. The lake as GCP nodes run it today: s3:// URLs signed with keys.
	old, err := lake.Open(ctx, lake.Config{
		CatalogDSN: catalog, DataPath: "s3://" + bucket + "/lake/",
		S3Region: s3test.Region, S3AccessKeyID: s3test.KeyID, S3SecretAccessKey: s3test.Secret, S3Endpoint: endpoint,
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
	out, err := s3test.Client(endpoint).ListObjectsV2(ctx, &s3.ListObjectsV2Input{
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

// shortLived stands in front of proxy, and takes a token for lifetime requests. The
// next one is there halfway, as from the metadata server.
func shortLived(t *testing.T, proxy *gcsauthtest.Proxy, tokens *gcsauthtest.Tokens, lifetime int) string {
	t.Helper()
	target, err := url.Parse(proxy.URL)
	require.NoError(t, err)
	forward := httputil.NewSingleHostReverseProxy(target)
	var mu sync.Mutex
	used, n := 0, 1
	name := func(n int) string { return fmt.Sprintf("short-%d", n) }
	tokens.Set(name(n))
	proxy.Allow(name(n))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		switch used++; used {
		case lifetime / 2:
			proxy.Allow(name(n + 1))
			tokens.Set(name(n + 1))
		case lifetime:
			proxy.Revoke(name(n))
			n, used = n+1, 0
		}
		mu.Unlock()
		time.Sleep(2 * time.Millisecond)
		forward.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// The erased car has rows in the file of every day, so its rewrite takes many times as
// long as one token lives.
func TestGCSBearer_ErasureOutlivesItsToken(t *testing.T) {
	const bucket, days = "din-gcs-erase", 24
	ctx := t.Context()
	proxy := gcsauthtest.StartProxy(t, s3test.Start(t, bucket))
	tokens := gcsauthtest.NewTokens("")
	lk, err := lake.Open(ctx, lake.Config{
		CatalogDSN: filepath.Join(t.TempDir(), "meta.ducklake"), DataPath: "gs://" + bucket + "/lake/",
		GCSTokenSource: tokens, GCSEndpoint: shortLived(t, proxy, tokens, 60), GCSRefreshInterval: 5 * time.Millisecond,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = lk.Close() })
	w, err := lk.NewWriter(ctx, lake.RawTable)
	require.NoError(t, err)
	t.Cleanup(func() { _ = w.Close() })
	for d := range days {
		day := time.Date(2026, 6, 1+d, 0, 0, 0, 0, time.UTC)
		require.NoError(t, w.WriteBundle(ctx, gcsBundle(fmt.Sprintf("d%02d", d), 640, day)))
	}
	n, err := lk.DeleteSubjectRows(ctx, "did:erc721:137:0xVeh:7", nil, nil)
	require.NoError(t, err)
	require.EqualValues(t, days*10, n)

	replaced, err := lk.RewriteTables(ctx, lake.EraseTables, func() {})
	require.NoError(t, err)
	t.Logf("%d requests refused", proxy.Denied())
	assert.Len(t, replaced, 2*days, "the file of each day and its delete file")
}

// Nobody knows yet how Google's storage answers a delete of several objects when one of
// them is gone already, as after a crash between the deletion and its commit, or after
// the database went back. In the worst case it calls that an error. din must get over it
// by itself: DuckLake takes no file off its list then, and would fail in every cycle.
func TestGCSBearer_CleanupOfAFileThatIsGone(t *testing.T) {
	// A folder's name can have what a pattern takes for more than itself.
	for _, folder := range []string{"history", "hist[1]", "a*b?"} {
		t.Run(folder, func(t *testing.T) { cleanupOfAFileThatIsGone(t, folder) })
	}
}

func cleanupOfAFileThatIsGone(t *testing.T, folder string) {
	const bucket = "din-gcs-gone"
	ctx := t.Context()
	endpoint := s3test.Start(t, bucket)
	proxy := gcsauthtest.StartProxy(t, endpoint)
	tokens := gcsauthtest.NewTokens("tok")
	proxy.Allow("tok")
	client := s3test.Client(endpoint)
	pass := httputil.NewSingleHostReverseProxy(must(url.Parse(proxy.URL)))
	var complaints, refused atomic.Int32
	remove := func(key string) bool {
		if key == folder+"/refused.parquet" && refused.Add(1) == 1 {
			return false
		}
		if _, err := client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: aws.String(bucket), Key: aws.String(key)}); err != nil {
			complaints.Add(1)
			return false
		}
		_, err := client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(bucket), Key: aws.String(key)})
		return err == nil
	}
	const noSuchKey = "<Code>NoSuchKey</Code><Message>The specified key does not exist.</Message>"
	strict := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodDelete:
			if !remove(strings.TrimPrefix(r.URL.Path, "/"+bucket+"/")) {
				w.WriteHeader(http.StatusNotFound)
				_, _ = io.WriteString(w, "<Error>"+noSuchKey+"</Error>")
			}
		case r.Method == http.MethodPost && r.URL.Query().Has("delete"):
			var in struct {
				Object []struct{ Key string }
			}
			if err := xml.NewDecoder(r.Body).Decode(&in); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			_, _ = io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?><DeleteResult>`)
			for _, o := range in.Object {
				if remove(o.Key) {
					_, _ = io.WriteString(w, "<Deleted><Key>"+o.Key+"</Key></Deleted>")
				} else {
					_, _ = io.WriteString(w, "<Error><Key>"+o.Key+"</Key>"+noSuchKey+"</Error>")
				}
			}
			_, _ = io.WriteString(w, "</DeleteResult>")
		default:
			pass.ServeHTTP(w, r)
		}
	}))
	t.Cleanup(strict.Close)

	lk, err := lake.Open(ctx, lake.Config{CatalogDSN: filepath.Join(t.TempDir(), "meta.ducklake"), DataPath: "gs://" + bucket + "/lake/",
		GCSTokenSource: tokens, GCSEndpoint: strict.URL})
	require.NoError(t, err)
	t.Cleanup(func() { _ = lk.Close() })
	w, err := lk.NewWriter(ctx, lake.RawTable)
	require.NoError(t, err)
	for i := range 4 {
		require.NoError(t, w.WriteBundle(ctx, gcsBundle(fmt.Sprint("a", i), 3000, time.Now().UTC().Truncate(24*time.Hour))))
	}
	require.NoError(t, w.Close())
	cycle := func(grace time.Duration) error {
		return lake.NewMaintainer(lk, lake.MaintConfig{FileCleanupGrace: grace}, zerolog.New(zerolog.NewTestWriter(t))).Cycle(ctx)
	}
	require.NoError(t, cycle(time.Hour)) // merges the four, and keeps them
	waiting := func() (paths []string) {
		rows, err := lk.DB().QueryContext(ctx, "SELECT path FROM __ducklake_metadata_lake.ducklake_files_scheduled_for_deletion")
		require.NoError(t, err)
		defer rows.Close() //nolint:errcheck
		for rows.Next() {
			var p string
			require.NoError(t, rows.Scan(&p))
			paths = append(paths, p[strings.LastIndex(p, "/")+1:])
		}
		require.NoError(t, rows.Err())
		return paths
	}
	objects := func() (keys []string) {
		out, err := client.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: aws.String(bucket)})
		require.NoError(t, err)
		for _, o := range out.Contents {
			keys = append(keys, aws.ToString(o.Key))
		}
		return keys
	}
	old := waiting()
	require.Len(t, old, 4)
	for _, k := range objects() {
		if strings.HasSuffix(k, old[0]) {
			require.True(t, remove(k))
		}
	}
	// Two that a backfill registered where they were, outside of the data path. The first
	// try deletes one, and the storage refuses the other.
	for i, name := range []string{"x", "refused"} {
		_, err := client.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String(bucket), Key: aws.String(folder + "/" + name + ".parquet"), Body: strings.NewReader("x")})
		require.NoError(t, err)
		_, err = lk.DB().ExecContext(ctx, `INSERT INTO __ducklake_metadata_lake.ducklake_files_scheduled_for_deletion (data_file_id, path, path_is_relative, schedule_start)
			VALUES (?, ?, false, now() - INTERVAL 1 DAY)`, 100000+i, "gs://"+bucket+"/"+folder+"/"+name+".parquet")
		require.NoError(t, err)
	}
	require.NoError(t, cycle(-1))
	assert.Positive(t, complaints.Load(), "the storage was asked for the file that is gone")
	assert.Empty(t, waiting())
	assert.Len(t, objects(), 1, "the merged file")
	assert.Equal(t, 12000, countRaw(t, lk))
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}
