package app

import (
	"context"
	"fmt"
	"time"

	"github.com/DIMO-Network/node-services/dq/internal/config"
	"github.com/DIMO-Network/node-services/dq/internal/gcsobj"
	"github.com/DIMO-Network/node-services/dq/pkg/eventrepo"
	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/credentials/endpointcreds"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

// s3RequestTimeout bounds every S3 request (the fetch presign/download and the
// materializer blob GET). Without it a black-holed connection (TCP established, body
// never arrives) hangs the caller forever — fatal for the single-writer materializer,
// whose blob resolution runs on a loop context that only cancels at shutdown, so a
// stalled GET would silently wedge decode fleet-wide. Tests shorten it.
var s3RequestTimeout = 30 * time.Second

// s3ClientFromSettings builds the client for blob payloads. Without keys in the
// settings it uses the AWS default chain (IRSA, instance profile), as the lake's
// DuckDB secret does; the client renews such credentials itself.
func s3ClientFromSettings(settings *config.Settings) (*s3.Client, error) {
	httpClient := awshttp.NewBuildableClient().WithTimeout(s3RequestTimeout)
	opts := []func(*awsconfig.LoadOptions) error{
		awsconfig.WithRegion(settings.S3AWSRegion),
		// Its timeout also bounds each request to STS for credentials.
		awsconfig.WithHTTPClient(httpClient),
		// The pod identity agent's client doesn't take that one by itself.
		awsconfig.WithEndpointCredentialOptions(func(o *endpointcreds.Options) { o.HTTPClient = httpClient }),
		awsconfig.WithRetryMaxAttempts(3),
	}
	if settings.S3AWSAccessKeyID != "" && settings.S3AWSSecretAccessKey != "" {
		opts = append(opts, awsconfig.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(
			settings.S3AWSAccessKeyID, settings.S3AWSSecretAccessKey, "")))
	}
	// Loaded, not an aws.Config made here: one without Credentials sends unsigned
	// requests, and S3 refuses them.
	conf, err := awsconfig.LoadDefaultConfig(context.Background(), opts...)
	if err != nil {
		return nil, fmt.Errorf("loading AWS config: %w", err)
	}
	return s3.NewFromConfig(conf, func(o *s3.Options) {
		// A custom endpoint (MinIO and friends) needs path-style addressing — the
		// virtual-hosted bucket-as-subdomain form AWS defaults to doesn't resolve
		// against a single-host store.
		if settings.S3Endpoint != "" {
			o.BaseEndpoint = aws.String(settings.S3Endpoint)
			o.UsePathStyle = true
		}
	}), nil
}

// blobStore reads blob payloads and presigns blob URLs for one bucket setting.
type blobStore struct {
	getter    eventrepo.ObjectGetter
	presigner eventrepo.Presigner
	// bucket is the bare bucket name handed to the getter and presigner.
	bucket string
}

// blobStoreFromSettings picks the blob backend from BLOB_BUCKET: a gs://
// bucket reads GCS natively with Application Default Credentials (Workload
// Identity on GKE, no keys); anything else uses the S3 client.
func blobStoreFromSettings(settings *config.Settings) (blobStore, error) {
	if gcsobj.IsGCSBucket(settings.BlobBucket) {
		c, err := gcsobj.New(context.Background(), s3RequestTimeout)
		if err != nil {
			return blobStore{}, fmt.Errorf("blob store: %w", err)
		}
		return blobStore{getter: c, presigner: c, bucket: gcsobj.BucketName(settings.BlobBucket)}, nil
	}
	c, err := s3ClientFromSettings(settings)
	if err != nil {
		return blobStore{}, fmt.Errorf("blob store: %w", err)
	}
	return blobStore{getter: c, presigner: s3.NewPresignClient(c), bucket: settings.BlobBucket}, nil
}
