package app

import (
	"bytes"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DIMO-Network/cloudevent"
	"github.com/DIMO-Network/node-services/dq/internal/config"
	"github.com/DIMO-Network/node-services/dq/pkg/eventrepo"
	"github.com/DIMO-Network/node-services/dq/pkg/grpc"
	"github.com/DIMO-Network/node-services/internal/s3test"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

// On AWS a pod has a role and the settings hold no keys. The client for large
// payloads must use the role, whichever way the pod gets it, and go on after its
// credentials ran out.
func TestBlobStore_UsesThePodsRole(t *testing.T) {
	const bucket, key, lifetime = "blobs", "cloudevent/blobs/1", 2 * time.Second
	payload := []byte("a payload too large for the row")
	role := s3test.StartRole(t, s3test.Start(t, bucket), lifetime)
	_, err := s3test.Client(role.Backend).PutObject(t.Context(), &s3.PutObjectInput{
		Bucket: aws.String(bucket), Key: aws.String(key), Body: bytes.NewReader(payload)})
	require.NoError(t, err)

	for name, env := range map[string]map[string]string{"token file": role.TokenFile(t), "pod identity": role.PodIdentity()} {
		t.Run(name, func(t *testing.T) {
			for k, v := range env {
				t.Setenv(k, v)
			}
			blobs, err := blobStoreFromSettings(&config.Settings{BlobBucket: bucket, S3AWSRegion: s3test.Region, S3Endpoint: role.Endpoint})
			require.NoError(t, err)
			get := func() {
				t.Helper()
				got, err := eventrepo.DownloadObject(t.Context(), blobs.getter, bucket, key)
				require.NoError(t, err)
				assert.Equal(t, payload, got)
			}
			get()
			time.Sleep(lifetime)
			get()

			signed, err := blobs.presigner.PresignGetObject(t.Context(), &s3.GetObjectInput{Bucket: aws.String(bucket), Key: aws.String(key)})
			require.NoError(t, err)
			resp, err := http.Get(signed.URL)
			require.NoError(t, err)
			defer resp.Body.Close() //nolint:errcheck
			got, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			assert.Equal(t, http.StatusOK, resp.StatusCode)
			assert.Equal(t, payload, got)
		})
	}
}

// An S3 server or a credentials service that takes a request and never answers must
// not hold up the materializer.
func TestBlobStore_GivesUpOnASilentServer(t *testing.T) {
	defer func(d time.Duration) { s3RequestTimeout = d }(s3RequestTimeout)
	s3RequestTimeout = 100 * time.Millisecond
	role := s3test.StartRole(t, s3test.Start(t, "blobs"), time.Hour)
	var asked atomic.Int64
	over := make(chan struct{})
	silent := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { asked.Add(1); <-over }))
	defer silent.Close()
	defer close(over)
	for name, tc := range map[string]struct{ s3, credentials string }{
		"S3":              {s3: silent.URL},
		"the credentials": {s3: role.Endpoint, credentials: silent.URL},
	} {
		t.Run(name, func(t *testing.T) {
			for k, v := range role.PodIdentity() {
				t.Setenv(k, v)
			}
			if tc.credentials != "" {
				t.Setenv("AWS_CONTAINER_CREDENTIALS_FULL_URI", tc.credentials)
			}
			asked.Store(0)
			blobs, err := blobStoreFromSettings(&config.Settings{BlobBucket: "blobs", S3AWSRegion: s3test.Region, S3Endpoint: tc.s3})
			require.NoError(t, err)
			done := make(chan error, 1)
			go func() {
				_, err := eventrepo.DownloadObject(t.Context(), blobs.getter, "blobs", "key")
				done <- err
			}()
			select {
			case err := <-done:
				require.Error(t, err)
				assert.Greater(t, asked.Load(), int64(1), "it asks again")
			case <-time.After(15 * time.Second):
				t.Fatal("it waits for ever")
			}
		})
	}
}

// A role that is only half configured stops dq at its start.
func TestBlobStore_ReportsBrokenCredentials(t *testing.T) {
	s3test.NoKeys(t)
	t.Setenv("AWS_WEB_IDENTITY_TOKEN_FILE", "/var/run/token")
	_, err := blobStoreFromSettings(&config.Settings{BlobBucket: "blobs", S3AWSRegion: s3test.Region})
	require.ErrorContains(t, err, "blob store: loading AWS config: role ARN is not set")
}

// A payload over din's limit, on a pod with a role and no keys: din puts it in the
// bucket, the materializer decodes it, a reader gets it back, and the events
// behind it aren't held up.
func TestLargePayload_WithNoKeysButARole(t *testing.T) {
	role := s3test.StartRole(t, s3test.Start(t, "node"), time.Minute)
	env := role.PodIdentity()
	const kmsKey = "arn:aws:kms:eu-central-1:000000000000:key/1"
	maps.Copy(env, map[string]string{
		"S3_KMS_KEY_ID": kmsKey,
		"S3_AWS_REGION": s3test.Region, "S3_ENDPOINT": role.Endpoint, "BLOB_BUCKET": "node",
		"DUCKLAKE_CATALOG_DSN": filepath.Join(t.TempDir(), "lake.ducklake"), "DUCKLAKE_DATA_PATH": "s3://node/lake/",
	})
	for k, v := range env {
		t.Setenv(k, v)
	}
	const large, small = "did:dimo:aaaaaaaaaaaaaaaaaaaaaaaa", "did:dimo:bbbbbbbbbbbbbbbbbbbbbbbb"
	now := time.Now().UTC().Truncate(time.Second)
	must := func(b []byte, err error) []byte { require.NoError(t, err); return b }
	status := func(subject string, speed float64, padding int) []byte {
		return must(json.Marshal(cloudevent.RawEvent{
			CloudEventHeader: cloudevent.CloudEventHeader{SpecVersion: cloudevent.SpecVersion, Type: cloudevent.TypeStatus, ID: subject,
				Subject: subject, Source: "did:dimo:source", Producer: subject, Time: now, DataVersion: "default/v1.0"},
			Data: must(json.Marshal(map[string]any{"padding": strings.Repeat("x", padding),
				"signals": []map[string]any{{"name": "speed", "timestamp": now, "value": speed}}})),
		}))
	}
	din := exec.Command("go", "run", "./din/tests/storeevents")
	din.Dir = "../../.."
	din.Env = os.Environ()
	din.Stdin = bytes.NewReader(slices.Concat(status(large, 61, 1<<20), status(small, 62, 0)))
	out, err := din.CombinedOutput()
	require.NoError(t, err, "%s", out)

	settings := &config.Settings{DuckLakeCatalogDSN: env["DUCKLAKE_CATALOG_DSN"], DuckLakeDataPath: env["DUCKLAKE_DATA_PATH"],
		BlobBucket: "node", S3AWSRegion: s3test.Region, S3Endpoint: role.Endpoint, S3KMSKeyID: kmsKey}
	duckSvc, _, runner, err := buildDuckLakeMaterializer(settings, time.Second, zerolog.Nop())
	require.NoError(t, err)
	t.Cleanup(func() { _ = duckSvc.Close() })
	for n := 1; n > 0; {
		n, err = runner.RunOnce(t.Context())
		require.NoError(t, err)
	}
	for subject, want := range map[string]float64{large: 61, small: 62} {
		var speed float64
		require.NoError(t, duckSvc.DB().QueryRowContext(t.Context(),
			"SELECT value_number FROM lake.signals WHERE subject = ? AND name = 'speed'", subject).Scan(&speed), subject)
		assert.Equal(t, want, speed)
	}
	// Enough rows for a file; the few above are in the catalog.
	_, err = duckSvc.DB().ExecContext(t.Context(), "CREATE TABLE lake.main.many AS SELECT range AS i FROM range(1000)")
	require.NoError(t, err)
	assert.Equal(t, []string{kmsKey}, slices.Collect(maps.Keys(role.KMSKeys())), "din's and the materializer's files are under the node's key")

	blobs, err := blobStoreFromSettings(settings)
	require.NoError(t, err)
	reader, err := newEventService(settings, duckSvc, blobs, zerolog.Nop())
	require.NoError(t, err)
	idx, err := reader.GetLatestIndex(t.Context(), &grpc.SearchOptions{Subject: wrapperspb.String(large)})
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(idx.Data.Key, eventrepo.BlobKeyPrefix), "din left the payload in the row: %s", idx.Data.Key)
	got, err := reader.GetCloudEventFromIndex(t.Context(), &idx)
	require.NoError(t, err)
	assert.Greater(t, len(got.Data), 1<<20)
}
