// Package s3test starts an S3 server for a test: versitygw or, where that isn't
// installed, minio.
package s3test

import (
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/internal/testenv"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/stretchr/testify/require"
)

// The server's root credentials and its region.
const (
	KeyID  = "s3testroot"
	Secret = "s3testsecret"
	Region = "eu-central-1" // not the one that clients take when nobody names one
)

// noKeys is an environment in which AWS's clients find no credentials.
func noKeys() map[string]string {
	env := map[string]string{"AWS_SHARED_CREDENTIALS_FILE": os.DevNull, "AWS_CONFIG_FILE": os.DevNull, "AWS_EC2_METADATA_DISABLED": "true"}
	for _, k := range []string{"AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_ROLE_ARN",
		"AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_CONTAINER_CREDENTIALS_FULL_URI", "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "AWS_ENDPOINT_URL", "AWS_ENDPOINT_URL_STS"} {
		env[k] = ""
	}
	return env
}

// NoKeys cuts the test off from the AWS keys and settings of whoever runs it, their
// files and their environment, so that it can't sign anything with them. Start does
// it. A test without a server that lets an AWS client look for credentials needs it.
func NoKeys(t *testing.T) {
	t.Helper()
	for k, v := range noKeys() {
		t.Setenv(k, v)
	}
}

// Start runs an S3 server until the test ends, makes bucket on it and returns its
// http:// endpoint. Without a server to start the test is skipped, or fails in CI;
// with -short it is skipped.
func Start(t *testing.T, bucket string) string {
	t.Helper()
	if testing.Short() {
		t.Skip("starts an S3 server")
	}
	NoKeys(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln.Addr().String()
	require.NoError(t, ln.Close())

	var cmd *exec.Cmd
	if bin, err := exec.LookPath("versitygw"); err == nil {
		cmd = exec.Command(bin, "--port", addr, "--region", Region, "--quiet", "--keep-alive", "posix", t.TempDir()) // or it closes each connection after one request
		cmd.Env = append(os.Environ(), "ROOT_ACCESS_KEY="+KeyID, "ROOT_SECRET_KEY="+Secret)
	} else if bin, err := exec.LookPath("minio"); err == nil {
		cmd = exec.Command(bin, "server", t.TempDir(), "--address", addr)
		cmd.Env = append(os.Environ(), "MINIO_ROOT_USER="+KeyID, "MINIO_ROOT_PASSWORD="+Secret, "MINIO_BROWSER=off")
	} else {
		testenv.Missing(t, "neither versitygw nor minio is on the PATH")
	}
	var out strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &out
	require.NoError(t, cmd.Start())
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if t.Failed() {
			t.Logf("%s: %s", cmd.Path, out.String())
		}
	})

	endpoint := "http://" + addr
	client := Client(endpoint)
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		_, err := client.CreateBucket(t.Context(), &s3.CreateBucketInput{Bucket: aws.String(bucket),
			CreateBucketConfiguration: &types.CreateBucketConfiguration{LocationConstraint: Region}})
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no bucket %s from %s: %v", bucket, cmd.Path, err)
		}
	}
	return endpoint
}

// Client talks to the server at endpoint with the root credentials.
func Client(endpoint string) *s3.Client {
	return s3.New(s3.Options{
		Region:       Region,
		BaseEndpoint: aws.String(endpoint),
		UsePathStyle: true,
		Credentials:  credentials.NewStaticCredentialsProvider(KeyID, Secret, ""),
	})
}
