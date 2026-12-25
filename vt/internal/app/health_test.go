package app

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Anybody can ask: the answer is whether vt works, and the log says what
// doesn't, once for each change.
func TestHealthRoutes(t *testing.T) {
	var log bytes.Buffer
	var problems map[string]string
	app := newFiberApp()
	registerHealth(app, zerolog.New(&log), func(context.Context) map[string]string { return problems })
	get := func(path string) (int, string) {
		resp, err := app.Test(httptest.NewRequest(http.MethodGet, path, nil))
		require.NoError(t, err)
		defer resp.Body.Close() //nolint:errcheck // fine for tests
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		return resp.StatusCode, string(body)
	}

	for _, tc := range []struct {
		name     string
		problems map[string]string
		status   int
		body     string
		logged   []string
	}{
		{"all is well", nil, http.StatusOK, `{"status":"ok"}`, nil},
		{"no database", map[string]string{"db": "dial tcp 10.0.1.5:5432: refused"}, http.StatusServiceUnavailable, `{"error":"unavailable"}`, []string{"10.0.1.5"}},
		{"still none, in other words", map[string]string{"db": "timeout"}, http.StatusServiceUnavailable, `{"error":"unavailable"}`, nil},
		{"nor NATS", map[string]string{"db": "timeout", "nats": "not connected"}, http.StatusServiceUnavailable, `{"error":"unavailable"}`, []string{"timeout", "not connected"}},
		{"all back", nil, http.StatusOK, `{"status":"ok"}`, []string{"healthy again"}},
	} {
		log.Reset()
		problems = tc.problems
		status, body := get("/health")
		assert.Equal(t, tc.status, status, tc.name)
		assert.Equal(t, tc.body, body, tc.name)
		if len(tc.logged) == 0 {
			assert.Empty(t, log.String(), tc.name)
		}
		assert.LessOrEqual(t, strings.Count(log.String(), "\n"), 1, tc.name)
		for _, want := range tc.logged {
			assert.Contains(t, log.String(), want, tc.name)
		}
		// A restart mends none of it.
		status, body = get("/ping")
		assert.Equal(t, http.StatusOK, status, tc.name)
		assert.Equal(t, `{"status":"ok"}`, body, tc.name)
	}
}
