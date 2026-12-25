package tests

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/dq/internal/service/duck"
	"github.com/DIMO-Network/node-services/internal/gcsauth/gcsauthtest"
	"github.com/DIMO-Network/node-services/internal/s3test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
)

// Queries that come together after a quiet spell open several connections at once.
// They share one DuckDB and its storage secret, and DuckDB fails the second of two that
// replace a secret at once. All must succeed, also while Google's token is replaced.
func TestLake_OpensManyConnectionsAtOnce(t *testing.T) {
	const conns, rounds = 12, 10
	s3 := s3test.Start(t, "lake")
	role := s3test.StartRole(t, s3, time.Hour)
	for k, v := range role.PodIdentity() {
		t.Setenv(k, v)
	}
	gcs, tokens := gcsauthtest.StartProxy(t, s3), gcsauthtest.NewTokens("0")
	gcs.Allow("0")
	for name, cfg := range map[string]duck.Config{
		"s3 with a role": {DataPath: "s3://lake/role/", S3Enabled: true, S3AWSRegion: s3test.Region, S3Endpoint: role.Endpoint},
		"s3 with keys":   {DataPath: "s3://lake/keys/", S3Enabled: true, S3AWSRegion: s3test.Region, S3Endpoint: s3, S3AWSAccessKeyID: s3test.KeyID, S3AWSSecretAccessKey: s3test.Secret},
		"gs":             {DataPath: "gs://lake/gs/", GCSEndpoint: gcs.URL, GCSTokenSource: tokens, GCSRefreshInterval: time.Millisecond},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := cfg
			cfg.DuckLakeEnabled, cfg.CatalogDSN, cfg.MaxConns = true, t.TempDir()+"/lake.ducklake", conns+1
			cfg.ConnMaxLifetime = time.Millisecond // so that each round opens new ones
			svc, err := duck.NewService(cfg)
			require.NoError(t, err)
			t.Cleanup(func() { _ = svc.Close() })
			for round := range rounds {
				token := fmt.Sprint(round)
				gcs.Allow(token)
				var opened sync.WaitGroup
				start, done := make(chan struct{}), make(chan struct{})
				opened.Add(conns)
				var all sync.WaitGroup
				for range conns {
					all.Go(func() {
						<-start
						conn, err := svc.DB().Conn(t.Context())
						opened.Done()
						if !assert.NoError(t, err) {
							return
						}
						<-done // no other gets this one
						_ = conn.Close()
					})
				}
				tokens.Set(token)
				close(start)
				opened.Wait()
				close(done)
				all.Wait()
				time.Sleep(5 * time.Millisecond)
			}
			if name == "s3 with a role" {
				assert.Equal(t, 1, role.Issued(), "one set of credentials does for all")
			}
		})
	}
}

// The service that hands out a role's credentials, or Google's token, is away for a
// while, or takes a request and never answers. What DuckDB holds is still good, so new
// connections must open without it, and at once. Only a start needs the service.
func TestLake_OpensConnectionsWhileTheCredentialsServiceIsAway(t *testing.T) {
	s3 := s3test.Start(t, "lake")
	role := s3test.StartRole(t, s3, time.Hour)
	gcs := gcsauthtest.StartProxy(t, s3)
	gcs.Allow("token")
	over := make(chan struct{})
	var asked atomic.Int64
	silent := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { asked.Add(1); <-over }))
	t.Cleanup(silent.Close)
	t.Cleanup(func() { close(over) })

	const uri = "AWS_CONTAINER_CREDENTIALS_FULL_URI"
	aws := duck.Config{DataPath: "s3://lake/role/", S3Enabled: true, S3AWSRegion: s3test.Region, S3Endpoint: role.Endpoint, S3RefreshInterval: 50 * time.Millisecond}
	google := &tokens{Tokens: gcsauthtest.NewTokens("token")}
	for name, tc := range map[string]struct {
		cfg  duck.Config
		away func(t *testing.T)
	}{
		"STS fails":    {aws, func(t *testing.T) { t.Setenv(uri, "http://127.0.0.1:1/") }},
		"STS hangs":    {aws, func(t *testing.T) { t.Setenv(uri, silent.URL) }},
		"Google fails": {duck.Config{DataPath: "gs://lake/gs/", GCSEndpoint: gcs.URL, GCSTokenSource: google, GCSRefreshInterval: 50 * time.Millisecond}, func(*testing.T) { google.away.Store(true) }},
	} {
		t.Run(name, func(t *testing.T) {
			for k, v := range role.PodIdentity() {
				t.Setenv(k, v)
			}
			cfg := tc.cfg
			cfg.DuckLakeEnabled, cfg.CatalogDSN, cfg.MaxConns = true, t.TempDir()+"/lake.ducklake", 8
			cfg.ConnMaxLifetime = time.Millisecond // each query opens one
			svc, err := duck.NewService(cfg)
			require.NoError(t, err)
			t.Cleanup(func() { _ = svc.Close() })
			_, err = svc.DB().ExecContext(t.Context(), "CREATE TABLE lake.main.t AS SELECT range AS i FROM range(100000)")
			require.NoError(t, err)

			tc.away(t)
			time.Sleep(200 * time.Millisecond) // a renewal is under way or has failed
			start := time.Now()
			for range 5 {
				var n int
				require.NoError(t, svc.DB().QueryRowContext(t.Context(), "SELECT count(i) FROM lake.main.t WHERE i >= 0").Scan(&n))
				time.Sleep(2 * time.Millisecond)
			}
			assert.Less(t, time.Since(start), 900*time.Millisecond, "nobody waits for the service")

			if name == "STS hangs" { // a start would take some seconds to give up
				assert.Positive(t, asked.Load(), "the renewal that hangs")
			} else {
				cfg.CatalogDSN = t.TempDir() + "/lake.ducklake"
				_, err = duck.NewService(cfg)
				require.Error(t, err, "a start has no credentials to go on with")
			}
		})
	}
}

// tokens is Google's token service, which can be away.
type tokens struct {
	*gcsauthtest.Tokens
	away atomic.Bool
}

func (s *tokens) Token() (*oauth2.Token, error) {
	if s.away.Load() {
		return nil, errors.New("the metadata server is away")
	}
	return s.Tokens.Token()
}
