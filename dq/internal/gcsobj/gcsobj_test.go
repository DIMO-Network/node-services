package gcsobj

import (
	"context"
	"io"
	"net/url"
	"strings"
	"testing"
	"time"

	"cloud.google.com/go/storage"
	"github.com/DIMO-Network/node-services/dq/pkg/eventrepo"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/fsouza/fake-gcs-server/fakestorage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGetObjectAndNotFound(t *testing.T) {
	srv := fakestorage.NewServer([]fakestorage.Object{{
		ObjectAttrs: fakestorage.ObjectAttrs{BucketName: "blobs", Name: "cloudevent/blobs/k1"},
		Content:     []byte("payload"),
	}})
	defer srv.Stop()
	c := NewFromClient(srv.Client(), 5*time.Second, storage.SignedURLOptions{})

	data, err := eventrepo.DownloadObject(context.Background(), c, "blobs", "cloudevent/blobs/k1")
	require.NoError(t, err)
	assert.Equal(t, "payload", string(data))

	out, err := c.GetObject(context.Background(), &s3.GetObjectInput{Bucket: aws.String("gs://blobs"), Key: aws.String("cloudevent/blobs/k1")})
	require.NoError(t, err)
	b, _ := io.ReadAll(out.Body)
	require.NoError(t, out.Body.Close())
	assert.Equal(t, "payload", string(b))
	assert.Equal(t, int64(7), aws.ToInt64(out.ContentLength))

	_, err = eventrepo.DownloadObject(context.Background(), c, "blobs", "cloudevent/blobs/missing")
	require.Error(t, err)
	assert.True(t, eventrepo.IsObjectNotFound(err), "a missing GCS object reads as permanent not-found: %v", err)
}

func TestPresignIsV4SignedForTheKey(t *testing.T) {
	srv := fakestorage.NewServer(nil)
	defer srv.Stop()
	var signed []byte
	c := NewFromClient(srv.Client(), time.Second, storage.SignedURLOptions{
		GoogleAccessID: "dq@proj.iam.gserviceaccount.com",
		SignBytes: func(b []byte) ([]byte, error) {
			signed = b
			return []byte("sig"), nil
		},
	})
	req, err := c.PresignGetObject(context.Background(), &s3.GetObjectInput{
		Bucket: aws.String("blobs"), Key: aws.String("cloudevent/blobs/k1"),
	}, s3.WithPresignExpires(10*time.Minute))
	require.NoError(t, err)
	u, err := url.Parse(req.URL)
	require.NoError(t, err)
	assert.True(t, strings.HasSuffix(u.Path, "/blobs/cloudevent/blobs/k1"), u.Path)
	q := u.Query()
	assert.Equal(t, "GOOG4-RSA-SHA256", q.Get("X-Goog-Algorithm"))
	assert.Contains(t, []string{"599", "600"}, q.Get("X-Goog-Expires"), "the requested 10m TTL")
	assert.Contains(t, q.Get("X-Goog-Credential"), "dq@proj.iam.gserviceaccount.com")
	assert.NotEmpty(t, signed, "the signer was asked to sign")
}
