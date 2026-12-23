// Package pgtest gives a test a Postgres database of its own.
package pgtest

import (
	"context"
	"net/url"
	"os"
	"strings"
	"testing"

	"crypto/rand"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

// URL creates an empty database on the server TEST_DATABASE_URL names and drops
// it after the test. Without that variable the test is skipped.
func URL(t *testing.T) string {
	t.Helper()
	server := os.Getenv("TEST_DATABASE_URL")
	if server == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	u, err := url.Parse(server)
	require.NoError(t, err)
	name := "relay_" + strings.ToLower(rand.Text())
	exec := func(sql string) {
		c, err := pgx.Connect(context.Background(), server)
		require.NoError(t, err)
		defer func() { _ = c.Close(context.Background()) }()
		_, err = c.Exec(context.Background(), sql)
		require.NoError(t, err)
	}
	exec("CREATE DATABASE " + name)
	t.Cleanup(func() { exec("DROP DATABASE " + name + " WITH (FORCE)") })
	u.Path = "/" + name
	return u.String()
}
