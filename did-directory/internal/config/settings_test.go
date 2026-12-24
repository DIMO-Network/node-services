package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestMain names a network, root keys and a list of entries for every test that
// is not about them: LoadConfig needs all three.
func TestMain(m *testing.M) { os.Exit(run(m)) }

func run(m *testing.M) int {
	dir, err := os.MkdirTemp("", "config")
	if err != nil {
		panic(err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	entries := filepath.Join(dir, "entries.json")
	if err := os.WriteFile(entries, []byte("[]"), 0o600); err != nil {
		panic(err)
	}
	for name, value := range map[string]string{"REGISTRY_NETWORK": "prod", "REGISTRY_ROOT_KEYS": rootKeysJSON(1), "REGISTRY_ENTRIES_FILE": entries} {
		if err := os.Setenv(name, value); err != nil {
			panic(err)
		}
	}
	return m.Run()
}

// A process without a network would check no genesis against the right one, so
// it does not start.
func TestLoadConfigRegistryNetwork(t *testing.T) {
	t.Setenv("REGISTRY_NETWORK", "")
	_, err := LoadConfig("/dev/null")
	require.ErrorContains(t, err, "REGISTRY_NETWORK is required")

	file := filepath.Join(t.TempDir(), "settings.yaml")
	require.NoError(t, os.WriteFile(file, []byte("REGISTRY_NETWORK: const1\n"), 0o600))
	s, err := LoadConfig(file)
	require.NoError(t, err)
	require.Equal(t, "const1", s.RegistryNetwork)

	t.Setenv("REGISTRY_NETWORK", "prod")
	s, err = LoadConfig(file)
	require.NoError(t, err)
	require.Equal(t, "prod", s.RegistryNetwork, "the environment wins")

	for _, bad := range []string{"Prod", "const_1", "a network", strings.Repeat("a", 33)} {
		t.Setenv("REGISTRY_NETWORK", bad)
		_, err = LoadConfig("/dev/null")
		require.ErrorContains(t, err, "REGISTRY_NETWORK", bad)
	}
}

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

func TestLoadConfigRateLimitDefaults(t *testing.T) {
	s, err := LoadConfig("/dev/null")
	require.NoError(t, err)
	require.Equal(t, RateLimit{PerSecond: DefaultRateLimitRPS, Burst: DefaultRateLimitBurst}, s.ReadLimit, "on by default")
	require.Equal(t, RateLimit{PerSecond: DefaultWriteRateLimitRPS, Burst: DefaultWriteRateLimitBurst}, s.WriteLimit, "on by default")
	require.Empty(t, s.TrustedProxyPrefixes)
}

func TestLoadConfigRateLimitEnv(t *testing.T) {
	t.Setenv("RATE_LIMIT_RPS", "50")
	t.Setenv("RATE_LIMIT_BURST", "75")
	t.Setenv("WRITE_RATE_LIMIT_RPS", "0")
	t.Setenv("TRUSTED_PROXIES", "10.0.0.0/8, 192.0.2.1")
	s, err := LoadConfig("/dev/null")
	require.NoError(t, err)
	require.Equal(t, RateLimit{PerSecond: 50, Burst: 75}, s.ReadLimit)
	require.Zero(t, s.WriteLimit.PerSecond, "0 turns the write limit off")
	require.Len(t, s.TrustedProxyPrefixes, 2)
}

func TestLoadConfigRejectsBadRateLimit(t *testing.T) {
	for name, bad := range map[string]string{
		"RATE_LIMIT_RPS":         "fast",
		"RATE_LIMIT_BURST":       "-1",
		"WRITE_RATE_LIMIT_RPS":   "-2",
		"WRITE_RATE_LIMIT_BURST": "1.5",
		"TRUSTED_PROXIES":        "ingress",
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, bad)
			_, err := LoadConfig("/dev/null")
			require.ErrorContains(t, err, name)
		})
	}
}
