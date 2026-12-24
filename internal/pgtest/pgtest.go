// Package pgtest gives a test a Postgres database of its own.
package pgtest

import (
	"context"
	"crypto/rand"
	"net/url"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"

	"github.com/DIMO-Network/node-services/internal/testenv"
)

// URL creates an empty database on the server TEST_DATABASE_URL names and drops
// it after the test. Without that variable the test is skipped, or fails in CI.
func URL(t *testing.T) string {
	t.Helper()
	return create(t, "")
}

// Copy is URL with everything that the database at dsn holds now. Nothing may be
// connected to that one.
func Copy(t *testing.T, dsn string) string {
	t.Helper()
	u, err := url.Parse(dsn)
	require.NoError(t, err)
	return create(t, " TEMPLATE "+strings.TrimPrefix(u.Path, "/"))
}

func create(t *testing.T, options string) string {
	t.Helper()
	server := testenv.Need(t, testenv.PostgresURL)
	u, err := url.Parse(server)
	require.NoError(t, err)
	name := "test_" + strings.ToLower(rand.Text())
	exec := func(sql string) {
		c, err := pgx.Connect(context.Background(), server)
		require.NoError(t, err)
		defer func() { _ = c.Close(context.Background()) }()
		_, err = c.Exec(context.Background(), sql)
		require.NoError(t, err)
	}
	exec("CREATE DATABASE " + name + options)
	t.Cleanup(func() { exec("DROP DATABASE " + name + " WITH (FORCE)") })
	u.Path = "/" + name
	return u.String()
}
