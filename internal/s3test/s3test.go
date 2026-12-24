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
	"github.com/stretchr/testify/require"
)

// The server's root credentials and its region.
const (
	KeyID  = "s3testroot"
	Secret = "s3testsecret"
	Region = "us-east-1"
)

// Start runs an S3 server until the test ends, makes bucket on it and returns its
// http:// endpoint. Without a server to start the test is skipped, or fails in CI;
// with -short it is skipped.
func Start(t *testing.T, bucket string) string {
	t.Helper()
	if testing.Short() {
		t.Skip("starts an S3 server")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln.Addr().String()
	require.NoError(t, ln.Close())

	var cmd *exec.Cmd
	if bin, err := exec.LookPath("versitygw"); err == nil {
		cmd = exec.Command(bin, "--port", addr, "--region", Region, "--quiet", "posix", t.TempDir())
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
		_, err := client.CreateBucket(t.Context(), &s3.CreateBucketInput{Bucket: aws.String(bucket)})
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
