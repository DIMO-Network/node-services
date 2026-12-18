package gcsstore

import (
	"bytes"
	"context"
	"testing"

	"github.com/fsouza/fake-gcs-server/fakestorage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newFake(t *testing.T) *Client {
	t.Helper()
	srv := fakestorage.NewServer(nil)
	t.Cleanup(srv.Stop)
	srv.CreateBucketWithOpts(fakestorage.CreateBucketOpts{Name: "blobs"})
	return NewFromClient(srv.Client(), "gs://blobs")
}

// The same surface TestMinIO_S3ClientParity pins for s3client.
func TestParityWithS3Client(t *testing.T) {
	c := newFake(t)
	ctx := context.Background()
	seed := map[string][]byte{
		"raw/type=dimo.status/date=2026-06-09/b.parquet": []byte("status-day2"),
		"raw/type=dimo.events/date=2026-06-09/a.parquet": []byte("events-day2"),
		"raw/type=dimo.status/date=2026-06-08/a.parquet": []byte("status-day1"),
		"cloudevent/blobs/payload-1":                     bytes.Repeat([]byte{0xAB}, 4096),
	}
	for k, v := range seed {
		require.NoError(t, c.PutObject(ctx, k, v))
	}
	objs, err := c.ListObjectsV2(ctx, "raw/type=")
	require.NoError(t, err)
	keys := make([]string, len(objs))
	for i, o := range objs {
		keys[i] = o.Key
		assert.Equal(t, int64(len(seed[o.Key])), o.Size)
	}
	assert.Equal(t, []string{
		"raw/type=dimo.events/date=2026-06-09/a.parquet",
		"raw/type=dimo.status/date=2026-06-08/a.parquet",
		"raw/type=dimo.status/date=2026-06-09/b.parquet",
	}, keys)

	objs, err = c.ListObjectsV2(ctx, "raw/type=dimo.unknown/")
	require.NoError(t, err)
	assert.Empty(t, objs)

	// Deleting listed keys plus a missing one is not an error.
	require.NoError(t, c.DeleteObjects(ctx, []string{"raw/type=dimo.events/date=2026-06-09/a.parquet", "does/not/exist"}))
	objs, err = c.ListObjectsV2(ctx, "raw/")
	require.NoError(t, err)
	assert.Len(t, objs, 2)
}

func TestBucketName(t *testing.T) {
	assert.True(t, IsGCSBucket("gs://b"))
	assert.False(t, IsGCSBucket("b"))
	assert.Equal(t, "b", BucketName("gs://b/"))
	assert.Equal(t, "b", BucketName("b"))
}
