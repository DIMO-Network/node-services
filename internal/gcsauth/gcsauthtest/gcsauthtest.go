// Package gcsauthtest stands in for GCS's XML API in tests: a MinIO server
// behind a proxy that accepts only bearer tokens it has been told are valid,
// the way GCS accepts Workload Identity access tokens, and re-signs each
// request for MinIO. DuckDB's httpfs speaks the same XML API to both, so a
// gs:// lake that works through the proxy differs from real GCS only in the
// token's issuer.
package gcsauthtest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"golang.org/x/oauth2"
)

const (
	minioCreds  = "minioadmin"
	minioRegion = "us-east-1"
)

// StartMinIO launches MinIO on a free port and returns its http:// endpoint.
// It skips the test in -short mode or when minio is not on PATH.
func StartMinIO(t *testing.T) string {
	t.Helper()
	if testing.Short() {
		t.Skip("skipping MinIO integration test in -short mode")
	}
	bin, err := exec.LookPath("minio")
	if err != nil {
		t.Skip("minio binary not on PATH; install with `brew install minio/stable/minio`")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	cmd := exec.Command(bin, "server", t.TempDir(), "--address", addr)
	cmd.Env = append(os.Environ(), "MINIO_ROOT_USER="+minioCreds, "MINIO_ROOT_PASSWORD="+minioCreds, "MINIO_BROWSER=off")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	endpoint := "http://" + addr
	deadline := time.Now().Add(30 * time.Second)
	for {
		resp, err := http.Get(endpoint + "/minio/health/live") //nolint:gosec,noctx // local test server
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return endpoint
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("minio did not become ready at %s", endpoint)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// S3Client is a MinIO client with the root credentials (for seeding and
// inspecting the bucket behind the proxy).
func S3Client(endpoint string) *s3.Client {
	return s3.New(s3.Options{
		Region:       minioRegion,
		BaseEndpoint: aws.String(endpoint),
		UsePathStyle: true,
		Credentials:  credentials.NewStaticCredentialsProvider(minioCreds, minioCreds, ""),
	})
}

// CreateBucket makes bucket on MinIO.
func CreateBucket(t *testing.T, endpoint, bucket string) {
	t.Helper()
	if _, err := S3Client(endpoint).CreateBucket(context.Background(), &s3.CreateBucketInput{Bucket: aws.String(bucket)}); err != nil {
		t.Fatalf("creating bucket %s: %v", bucket, err)
	}
}

// MinIOKeys returns the MinIO root credentials and region, for tests that
// first build a lake the old way (HMAC-style keys) and then move it to
// bearer tokens.
func MinIOKeys() (keyID, secret, region string) { return minioCreds, minioCreds, minioRegion }

// Proxy is the bearer-token front for MinIO.
type Proxy struct {
	// URL is the proxy's http:// endpoint, for the GCS secret's ENDPOINT.
	URL string

	minio  *url.URL
	mu     sync.Mutex
	valid  map[string]bool
	seen   map[string]int // requests per method that passed
	denied int
}

// StartProxy fronts the MinIO endpoint. No token is valid until Allow.
func StartProxy(t *testing.T, minioEndpoint string) *Proxy {
	t.Helper()
	u, err := url.Parse(minioEndpoint)
	if err != nil {
		t.Fatal(err)
	}
	p := &Proxy{minio: u, valid: map[string]bool{}, seen: map[string]int{}}
	srv := httptest.NewServer(http.HandlerFunc(p.serve))
	t.Cleanup(srv.Close)
	p.URL = srv.URL
	return p
}

// Allow makes tok valid.
func (p *Proxy) Allow(tok string) { p.mu.Lock(); p.valid[tok] = true; p.mu.Unlock() }

// Revoke makes tok invalid, as GCS does once a token expires.
func (p *Proxy) Revoke(tok string) { p.mu.Lock(); delete(p.valid, tok); p.mu.Unlock() }

// Denied counts requests refused for a missing or invalid bearer token.
func (p *Proxy) Denied() int { p.mu.Lock(); defer p.mu.Unlock(); return p.denied }

// Seen counts accepted requests by HTTP method.
func (p *Proxy) Seen(method string) int { p.mu.Lock(); defer p.mu.Unlock(); return p.seen[method] }

func (p *Proxy) serve(w http.ResponseWriter, r *http.Request) {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	p.mu.Lock()
	if !ok || !p.valid[tok] {
		p.denied++
		p.mu.Unlock()
		w.Header().Set("Content-Type", "application/xml")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?><Error><Code>AuthenticationRequired</Code><Message>Invalid Credentials</Message></Error>`)
		return
	}
	p.seen[r.Method]++
	p.mu.Unlock()

	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	target := *p.minio
	target.Path = r.URL.Path
	target.RawPath = r.URL.RawPath
	target.RawQuery = r.URL.RawQuery
	out, err := http.NewRequestWithContext(r.Context(), r.Method, target.String(), bytes.NewReader(body))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	for k, vs := range r.Header {
		switch http.CanonicalHeaderKey(k) {
		case "Authorization", "Host", "Content-Length", "Connection", "Accept-Encoding":
			continue
		}
		for _, v := range vs {
			out.Header.Add(k, v)
		}
	}
	out.ContentLength = int64(len(body))
	sum := sha256.Sum256(body)
	hash := hex.EncodeToString(sum[:])
	out.Header.Set("X-Amz-Content-Sha256", hash)
	creds := aws.Credentials{AccessKeyID: minioCreds, SecretAccessKey: minioCreds}
	if err := v4.NewSigner(func(o *v4.SignerOptions) { o.DisableURIPathEscaping = true }).SignHTTP(r.Context(), creds, out, hash, "s3", minioRegion, time.Now()); err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	resp, err := http.DefaultClient.Do(out)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close() //nolint:errcheck
	for k, vs := range resp.Header {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

// Tokens is an oauth2.TokenSource whose token the test rotates, standing in
// for the metadata server. Each token claims an hour of life.
type Tokens struct {
	mu  sync.Mutex
	tok string
}

// NewTokens starts with tok.
func NewTokens(tok string) *Tokens { return &Tokens{tok: tok} }

// Set makes tok the token handed out from now on.
func (s *Tokens) Set(tok string) { s.mu.Lock(); s.tok = tok; s.mu.Unlock() }

// Token implements oauth2.TokenSource. The expiry sits inside gcsauth's
// early-refresh window, so every call reaches here and rotation is seen at
// once.
func (s *Tokens) Token() (*oauth2.Token, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return &oauth2.Token{AccessToken: s.tok, TokenType: "Bearer", Expiry: time.Now().Add(time.Minute)}, nil
}
