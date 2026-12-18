// Package gcsstore is the Google Cloud Storage objstore.Store implementation.
// It talks to GCS natively (JSON API) with Application Default Credentials,
// so on GKE the pod's Workload Identity service account is the only
// credential: no HMAC keys. Semantics match s3client where consumers can
// tell: lexicographic listing, key-prefix (not directory) list semantics,
// and deleting a missing key is not an error.
package gcsstore

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"cloud.google.com/go/storage"
	"github.com/DIMO-Network/node-services/din/internal/objstore"
	"github.com/DIMO-Network/node-services/din/internal/split"
	"golang.org/x/sync/errgroup"
	"google.golang.org/api/iterator"
	"google.golang.org/api/option"
)

var (
	_ objstore.Store    = (*Client)(nil)
	_ split.ObjectStore = (*Client)(nil)
)

const (
	// putObjectTimeout bounds one blob upload on the ingest hot path, like
	// s3client: a stalled endpoint becomes a fast error and WAL redelivery.
	putObjectTimeout = 30 * time.Second
	// deleteConcurrency bounds parallel single-object deletes. GCS has no
	// multi-object delete in its native API.
	deleteConcurrency = 16
)

// Scheme prefixes a bucket setting that names a GCS bucket.
const Scheme = "gs://"

// IsGCSBucket reports whether a bucket setting names a GCS bucket.
func IsGCSBucket(bucket string) bool { return strings.HasPrefix(bucket, Scheme) }

// BucketName strips the gs:// scheme and any trailing slash.
func BucketName(bucket string) string {
	return strings.TrimSuffix(strings.TrimPrefix(bucket, Scheme), "/")
}

// Client is a bucket-bound GCS wrapper.
type Client struct {
	client *storage.Client
	bucket *storage.BucketHandle
	name   string
}

// New builds a Client for bucket ("gs://name" or a bare name) with ADC.
// opts are passed to storage.NewClient (tests point it at an emulator).
func New(ctx context.Context, bucket string, opts ...option.ClientOption) (*Client, error) {
	name := BucketName(bucket)
	if name == "" {
		return nil, errors.New("gcs bucket is required")
	}
	c, err := storage.NewClient(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("creating GCS client: %w", err)
	}
	return &Client{client: c, bucket: c.Bucket(name), name: name}, nil
}

// NewFromClient wraps an existing storage client (tests).
func NewFromClient(c *storage.Client, bucket string) *Client {
	name := BucketName(bucket)
	return &Client{client: c, bucket: c.Bucket(name), name: name}
}

// PutObject uploads body under key.
func (c *Client) PutObject(ctx context.Context, key string, body []byte) error {
	ctx, cancel := context.WithTimeout(ctx, putObjectTimeout)
	defer cancel()
	w := c.bucket.Object(key).NewWriter(ctx)
	w.ContentType = "application/octet-stream"
	// One request for the whole body: blobs are bounded by the split
	// threshold, so a resumable session would only add a round trip.
	w.ChunkSize = 0
	if _, err := w.Write(body); err != nil {
		_ = w.Close()
		return fmt.Errorf("put object %s/%s: %w", c.name, key, err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("put object %s/%s: %w", c.name, key, err)
	}
	return nil
}

// ListObjectsV2 lists all objects under prefix in lexicographic key order.
func (c *Client) ListObjectsV2(ctx context.Context, prefix string) ([]objstore.ObjectInfo, error) {
	q := &storage.Query{Prefix: prefix}
	if err := q.SetAttrSelection([]string{"Name", "Size"}); err != nil {
		return nil, fmt.Errorf("listing objects under %s/%s: %w", c.name, prefix, err)
	}
	var out []objstore.ObjectInfo
	it := c.bucket.Objects(ctx, q)
	for {
		attrs, err := it.Next()
		if errors.Is(err, iterator.Done) {
			return out, nil
		}
		if err != nil {
			return nil, fmt.Errorf("listing objects under %s/%s: %w", c.name, prefix, err)
		}
		out = append(out, objstore.ObjectInfo{Key: attrs.Name, Size: attrs.Size})
	}
}

// DeleteObjects removes keys. A missing key is not an error. The first
// failure is returned, wrapped.
func (c *Client) DeleteObjects(ctx context.Context, keys []string) error {
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(deleteConcurrency)
	for _, k := range keys {
		g.Go(func() error {
			err := c.bucket.Object(k).Delete(gctx)
			if err == nil || errors.Is(err, storage.ErrObjectNotExist) {
				return nil
			}
			return fmt.Errorf("delete object %s/%s: %w", c.name, k, err)
		})
	}
	return g.Wait()
}

// Close releases the underlying client.
func (c *Client) Close() error { return c.client.Close() }
