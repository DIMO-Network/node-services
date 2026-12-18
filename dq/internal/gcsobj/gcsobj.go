// Package gcsobj serves dq's blob reads and presigned blob URLs from Google
// Cloud Storage with Application Default Credentials: on GKE, the pod's
// Workload Identity service account, no HMAC keys. It implements the
// S3-shaped eventrepo.ObjectGetter and eventrepo.Presigner so the fetch path
// and the materializer stay storage-neutral.
package gcsobj

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"cloud.google.com/go/storage"
	"github.com/DIMO-Network/node-services/dq/pkg/eventrepo"
	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"google.golang.org/api/option"
)

var (
	_ eventrepo.ObjectGetter = (*Client)(nil)
	_ eventrepo.Presigner    = (*Client)(nil)
)

// Scheme prefixes a BLOB_BUCKET value that names a GCS bucket.
const Scheme = "gs://"

// defaultPresignTTL applies when a caller sets no expiry.
const defaultPresignTTL = 15 * time.Minute

// IsGCSBucket reports whether a bucket setting names a GCS bucket.
func IsGCSBucket(bucket string) bool { return strings.HasPrefix(bucket, Scheme) }

// BucketName strips the gs:// scheme and any trailing slash.
func BucketName(bucket string) string {
	return strings.TrimSuffix(strings.TrimPrefix(bucket, Scheme), "/")
}

// Client reads objects and signs GET URLs. The bucket comes from each
// request, as with the S3 client it stands in for.
type Client struct {
	client  *storage.Client
	timeout time.Duration
	// signOpts are merged into every SignedURL call (tests inject a signer).
	signOpts storage.SignedURLOptions
}

// New builds a Client with ADC. timeout bounds each GET, body read included.
func New(ctx context.Context, timeout time.Duration, opts ...option.ClientOption) (*Client, error) {
	c, err := storage.NewClient(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("creating GCS client: %w", err)
	}
	return &Client{client: c, timeout: timeout}, nil
}

// NewFromClient wraps an existing storage client (tests). signOpts carries
// GoogleAccessID/SignBytes when the client has no signing identity.
func NewFromClient(c *storage.Client, timeout time.Duration, signOpts storage.SignedURLOptions) *Client {
	return &Client{client: c, timeout: timeout, signOpts: signOpts}
}

// GetObject reads params.Key from params.Bucket. A missing object returns
// *types.NoSuchKey, so eventrepo.IsObjectNotFound classifies it as permanent.
func (c *Client) GetObject(ctx context.Context, params *s3.GetObjectInput, _ ...func(*s3.Options)) (*s3.GetObjectOutput, error) {
	bucket, key := BucketName(aws.ToString(params.Bucket)), aws.ToString(params.Key)
	cancel := context.CancelFunc(func() {})
	if c.timeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, c.timeout)
	}
	r, err := c.client.Bucket(bucket).Object(key).NewReader(ctx)
	if err != nil {
		cancel()
		if errors.Is(err, storage.ErrObjectNotExist) {
			return nil, &types.NoSuchKey{Message: aws.String(err.Error())}
		}
		return nil, err
	}
	return &s3.GetObjectOutput{
		Body:          &cancelOnClose{ReadCloser: r, cancel: cancel},
		ContentLength: aws.Int64(r.Attrs.Size),
	}, nil
}

// PresignGetObject returns a V4 signed GET URL. With ADC on GKE the storage
// client signs through the IAM Credentials signBlob API as the pod's service
// account, which therefore needs iam.serviceAccounts.signBlob on itself.
func (c *Client) PresignGetObject(_ context.Context, params *s3.GetObjectInput, optFns ...func(*s3.PresignOptions)) (*v4.PresignedHTTPRequest, error) {
	var po s3.PresignOptions
	for _, fn := range optFns {
		fn(&po)
	}
	ttl := po.Expires
	if ttl <= 0 {
		ttl = defaultPresignTTL
	}
	opts := c.signOpts
	opts.Scheme = storage.SigningSchemeV4
	opts.Method = "GET"
	opts.Expires = time.Now().Add(ttl)
	bucket, key := BucketName(aws.ToString(params.Bucket)), aws.ToString(params.Key)
	u, err := c.client.Bucket(bucket).SignedURL(key, &opts)
	if err != nil {
		return nil, fmt.Errorf("signing GCS URL: %w", err)
	}
	return &v4.PresignedHTTPRequest{URL: u, Method: "GET"}, nil
}

// Close releases the underlying client.
func (c *Client) Close() error { return c.client.Close() }

type cancelOnClose struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (c *cancelOnClose) Close() error {
	err := c.ReadCloser.Close()
	c.cancel()
	return err
}
