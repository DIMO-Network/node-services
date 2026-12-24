package tests

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/dq/internal/service/duck"
	"github.com/DIMO-Network/node-services/internal/gcsauth/gcsauthtest"
	"github.com/DIMO-Network/node-services/internal/s3test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Queries that come together after a quiet spell open several connections at once,
// and each writes the storage secret of the one DuckDB behind them. All must succeed,
// also while Google's token is replaced.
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
				assert.Equal(t, 1, role.Issued(), "one set of credentials does for the burst")
			}
		})
	}
}
