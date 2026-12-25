package duckext

import (
	"database/sql"
	"maps"
	"testing"

	_ "github.com/duckdb/duckdb-go/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func run(t *testing.T, stmts ...string) error {
	t.Helper()
	db, err := sql.Open("duckdb", "")
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	db.SetMaxOpenConns(1)
	for _, q := range stmts {
		if _, err := db.ExecContext(t.Context(), q); err != nil {
			return err
		}
	}
	return nil
}

// Every extension that a service loads is the build that the list has: this is where a
// new one on DuckDB's server shows first.
func TestLoad_TheBuildsAreTheListed(t *testing.T) {
	all := []string{"ducklake", "postgres", "httpfs", "aws", "spatial"}
	require.NoError(t, run(t, append(Setup(""), Load("", all...)...)...))
	require.NoError(t, run(t, Setup("")...), "nothing loaded")
}

// Another build, or an extension that the list doesn't have, stops the program that
// loads it and the build that installs it.
func TestLoad_AnotherBuildIsRefused(t *testing.T) {
	listed := maps.Clone(builds)
	t.Cleanup(func() { builds = listed })
	for name, list := range map[string]map[string]string{
		"another build": {"ducklake": "0000000000", "httpfs": listed["httpfs"]},
		"not listed":    {"httpfs": listed["httpfs"]},
	} {
		t.Run(name, func(t *testing.T) {
			builds = list
			err := run(t, append(Setup(""), Load("", "httpfs", "ducklake")...)...)
			require.ErrorContains(t, err, "ducklake "+listed["ducklake"])
			assert.NotContains(t, err.Error(), "httpfs")
			// The image's build: into a folder that DuckDB's own copy is in already, so that
			// nothing is downloaded here.
			err = run(t, append(Setup(""), Install("httpfs", "ducklake")...)...)
			require.ErrorContains(t, err, "ducklake "+listed["ducklake"])
			require.NoError(t, run(t, append(Setup(""), Load("", "httpfs")...)...), "the listed one alone")
		})
	}
}
