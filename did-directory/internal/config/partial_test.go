package config

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// The freeze of a registry goes by the database alone, so nothing else that is wrong
// with the settings may keep it from being found.
func TestDatabaseURLNeedsNothingElse(t *testing.T) {
	broken := "PORT: eighty\nREGISTRY_NETWORK: [not, a, name]\nMIRROR_MAX_LAG: soon\n"
	for name, value := range map[string]string{"REGISTRY_NETWORK": "", "REGISTRY_ROOT_KEYS": "stale", "REGISTRY_ENTRIES_FILE": "none", "MAX_OPERATIONS_PER_DID": "x", "DATABASE_URL": ""} {
		t.Setenv(name, value)
	}
	path := file(t, broken+"DATABASE_URL: postgres://file\n")
	_, err := LoadConfig(path)
	require.Error(t, err)
	url, err := DatabaseURL(path)
	require.NoError(t, err)
	require.Equal(t, "postgres://file", url)
	for _, missing := range []string{file(t, broken), "/dev/null", "/no/such/file", file(t, "a: b: c")} {
		_, err = DatabaseURL(missing)
		require.ErrorContains(t, err, "DATABASE_URL")
	}
	t.Setenv("DATABASE_URL", "postgres://env")
	for _, any := range []string{path, "/no/such/file", file(t, "a: b: c")} {
		url, err = DatabaseURL(any)
		require.NoError(t, err)
		require.Equal(t, "postgres://env", url)
	}
}
