package config

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLoadConfigLimitEnv(t *testing.T) {
	t.Setenv("MAX_OPERATIONS_PER_DID", "42")
	t.Setenv("EXPORT_PAGE_SIZE", "7")
	s, err := LoadConfig("/dev/null")
	require.NoError(t, err)
	require.Equal(t, 42, s.MaxOperationsPerDID)
	require.Equal(t, 7, s.ExportPageSize)
}

func TestLoadConfigLimitEnvDefaults(t *testing.T) {
	s, err := LoadConfig("/dev/null")
	require.NoError(t, err)
	require.Equal(t, 1000, s.MaxOperationsPerDID)
	require.Equal(t, 100, s.ExportPageSize)
}

func TestLoadConfigRejectsBadLimits(t *testing.T) {
	for _, name := range []string{"MAX_OPERATIONS_PER_DID", "EXPORT_PAGE_SIZE"} {
		for _, bad := range []string{"abc", "0", "-5", "1.5"} {
			t.Run(name+"="+bad, func(t *testing.T) {
				t.Setenv(name, bad)
				_, err := LoadConfig("/dev/null")
				require.ErrorContains(t, err, name)
			})
		}
	}
}

func TestLoadConfigMirror(t *testing.T) {
	s, err := LoadConfig("/dev/null")
	require.NoError(t, err)
	require.Empty(t, s.UpstreamURL, "a central registry by default")

	t.Setenv("UPSTREAM_URL", "https://directory.example/")
	t.Setenv("MIRROR_POLL_INTERVAL", "250ms")
	t.Setenv("MIRROR_MAX_LAG", "3s")
	s, err = LoadConfig("/dev/null")
	require.NoError(t, err)
	require.Equal(t, "https://directory.example", s.UpstreamURL)
	require.Equal(t, "250ms", s.MirrorPollInterval.String())
	require.Equal(t, "3s", s.MirrorMaxLag.String())
}

func TestLoadConfigRejectsBadMirror(t *testing.T) {
	for name, env := range map[string]map[string]string{
		"not a URL":          {"UPSTREAM_URL": "directory.example"},
		"bad interval":       {"UPSTREAM_URL": "http://d", "MIRROR_POLL_INTERVAL": "soon"},
		"lag below the poll": {"UPSTREAM_URL": "http://d", "MIRROR_POLL_INTERVAL": "5s", "MIRROR_MAX_LAG": "2s"},
		"non-positive poll":  {"UPSTREAM_URL": "http://d", "MIRROR_POLL_INTERVAL": "0s"},
	} {
		t.Run(name, func(t *testing.T) {
			for k, v := range env {
				t.Setenv(k, v)
			}
			_, err := LoadConfig("/dev/null")
			require.Error(t, err)
		})
	}
}
