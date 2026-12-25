// Package testenv looks up what a test needs from outside: a database, a
// program. On a developer's machine a test without it is skipped. In CI, which
// sets the CI variable, it fails, so that a job which lacks a setting is seen.
package testenv

import (
	"os"
	"testing"
)

// PostgresURL names the variable that holds the URL of a Postgres server on
// which the tests may create databases.
const PostgresURL = "TEST_DATABASE_URL"

// Need returns the variable name. Without it the test is skipped, or fails in CI.
func Need(t testing.TB, name string) string {
	t.Helper()
	v := os.Getenv(name)
	if v == "" {
		Missing(t, name+" is not set")
	}
	return v
}

// Want returns the variable name for a test that also runs without it, on fewer
// cases: empty when it is not set, but in CI the test fails.
func Want(t testing.TB, name string) string {
	t.Helper()
	v := os.Getenv(name)
	if v == "" && inCI() {
		Missing(t, name+" is not set")
	}
	return v
}

// Missing ends a test that lacks what it needs: skipped, or failed in CI.
func Missing(t testing.TB, what string) {
	t.Helper()
	if inCI() {
		t.Fatalf("%s: in CI every test runs", what)
	}
	t.Skip(what)
}

func inCI() bool { return os.Getenv("CI") != "" }
