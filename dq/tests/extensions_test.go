package tests

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/dq/internal/service/duck"
	"github.com/DIMO-Network/node-services/internal/gcsauth/gcsauthtest"
	"github.com/DIMO-Network/node-services/internal/pgtest"
	"github.com/DIMO-Network/node-services/internal/s3test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The image holds the extensions that installext puts there, and a pod can add none:
// its file system is read-only. Every kind of lake must open with those alone, for the
// materializer, which writes it, and for the query fleet, which reads it.
func TestLake_OpensWithTheImagesExtensions(t *testing.T) {
	extensions := filepath.Join(t.TempDir(), "extensions")
	install := exec.Command("go", "run", "../internal/service/duck/installext", "-dir", extensions) // as in the Dockerfile
	out, err := install.CombinedOutput()
	require.NoError(t, err, "%s", out)
	require.NoError(t, filepath.WalkDir(extensions, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return err
		}
		t.Cleanup(func() { _ = os.Chmod(p, 0o755) })
		return os.Chmod(p, 0o555)
	}))
	t.Setenv("HOME", "/nonexistent") // where DuckDB would look next

	s3 := s3test.Start(t, "lake")
	role := s3test.StartRole(t, s3, time.Hour)
	for k, v := range role.PodIdentity() {
		t.Setenv(k, v)
	}
	gcs := gcsauthtest.StartProxy(t, s3)
	gcs.Allow("token")

	data := map[string]duck.Config{
		"local":          {DataPath: t.TempDir()},
		"s3 with a role": {DataPath: "s3://lake/role/", S3Enabled: true, S3AWSRegion: s3test.Region, S3Endpoint: role.Endpoint},
		"s3 with keys":   {DataPath: "s3://lake/keys/", S3Enabled: true, S3AWSRegion: s3test.Region, S3Endpoint: s3, S3AWSAccessKeyID: s3test.KeyID, S3AWSSecretAccessKey: s3test.Secret},
		"gs":             {DataPath: "gs://lake/gs/", GCSEndpoint: gcs.URL, GCSTokenSource: gcsauthtest.NewTokens("token")},
	}
	catalogs := map[string]func(t *testing.T) string{
		"file":     func(t *testing.T) string { return filepath.Join(t.TempDir(), "lake.ducklake") },
		"postgres": func(t *testing.T) string { return pgtest.URL(t) },
	}
	for name, cfg := range data {
		for catalog, dsn := range catalogs {
			t.Run(name+", "+catalog, func(t *testing.T) {
				cfg := cfg
				cfg.DuckLakeEnabled, cfg.CatalogDSN, cfg.DuckDBExtensionDir = true, dsn(t), extensions
				w, err := duck.NewService(cfg)
				require.NoError(t, err)
				defer w.Close() //nolint:errcheck
				_, err = w.DB().ExecContext(t.Context(), "CREATE TABLE lake.main.t AS SELECT range AS i FROM range(100000)")
				require.NoError(t, err)
				require.NoError(t, w.Close()) // a file catalog has one user at a time

				cfg.ReadOnly, cfg.LoadSpatial = true, true
				r, err := duck.NewService(cfg)
				require.NoError(t, err)
				defer r.Close() //nolint:errcheck
				var itself bool
				require.NoError(t, r.DB().QueryRowContext(t.Context(),
					"SELECT current_setting('autoinstall_known_extensions') OR current_setting('autoload_known_extensions')").Scan(&itself))
				assert.False(t, itself, "DuckDB fetches or loads what nobody asked for")
				var n int
				require.NoError(t, r.DB().QueryRowContext(t.Context(),
					"SELECT count(*) FROM lake.main.t WHERE ST_Distance_Sphere(ST_Point(0, 0), ST_Point(0, i / 100000)) < 1000000").Scan(&n))
				assert.Equal(t, 100000, n)
			})
		}
	}
}
