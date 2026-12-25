package tests

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/din/internal/lake"
	"github.com/DIMO-Network/node-services/internal/gcsauth/gcsauthtest"
	"github.com/DIMO-Network/node-services/internal/pgtest"
	"github.com/DIMO-Network/node-services/internal/s3test"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The image holds the extensions that `din install-duckdb-extensions` puts there,
// and a pod can add none: its file system is read-only. Every kind of lake must open,
// be written and be compacted with those alone.
func TestLake_OpensWithTheImagesExtensions(t *testing.T) {
	extensions := filepath.Join(t.TempDir(), "extensions")
	require.NoError(t, lake.InstallExtensions(t.Context(), extensions))
	readOnly(t, extensions)
	t.Setenv("HOME", "/nonexistent") // where DuckDB would look next

	s3 := s3test.Start(t, "lake")
	role := s3test.StartRole(t, s3, time.Hour)
	for k, v := range role.PodIdentity() {
		t.Setenv(k, v)
	}
	gcs := gcsauthtest.StartProxy(t, s3)
	gcs.Allow("token")

	data := map[string]lake.Config{
		"local":          {DataPath: t.TempDir(), Encrypted: true},
		"s3 with a role": {DataPath: "s3://lake/role/", S3Region: s3test.Region, S3Endpoint: role.Endpoint},
		"s3 with keys":   {DataPath: "s3://lake/keys/", S3Region: s3test.Region, S3Endpoint: s3, S3AccessKeyID: s3test.KeyID, S3SecretAccessKey: s3test.Secret},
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
				cfg.CatalogDSN, cfg.ExtensionDir = dsn(t), extensions
				lk, err := lake.Open(t.Context(), cfg)
				require.NoError(t, err)
				t.Cleanup(func() { _ = lk.Close() })
				var itself bool
				require.NoError(t, lk.DB().QueryRowContext(t.Context(),
					"SELECT current_setting('autoinstall_known_extensions') OR current_setting('autoload_known_extensions')").Scan(&itself))
				assert.False(t, itself, "DuckDB fetches or loads what nobody asked for")
				w, err := lk.NewWriter(t.Context(), lake.RawTable)
				require.NoError(t, err)
				t.Cleanup(func() { _ = w.Close() })
				require.NoError(t, w.WriteBundle(t.Context(), roleEvents("a")))
				require.NoError(t, lake.NewMaintainer(lk, lake.MaintConfig{}, zerolog.Nop()).Cycle(t.Context()))
			})
		}
	}
}

func readOnly(t *testing.T, dir string) {
	t.Helper()
	require.NoError(t, filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return err
		}
		t.Cleanup(func() { _ = os.Chmod(p, 0o755) })
		return os.Chmod(p, 0o555)
	}))
}
