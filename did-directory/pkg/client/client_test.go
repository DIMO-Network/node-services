package client

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTypedErrors(t *testing.T) {
	calls := map[string]func(c *Client) error{
		"Resolve":       func(c *Client) error { _, err := c.Resolve(context.Background(), "did:x:1"); return err },
		"ResolveLatest": func(c *Client) error { _, err := c.ResolveLatest(context.Background(), "did:x:1"); return err },
		"Control":       func(c *Client) error { _, err := c.Control(context.Background(), "did:x:1"); return err },
		"AuditLog":      func(c *Client) error { _, err := c.AuditLog(context.Background(), "did:x:1"); return err },
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			status := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(status)
				_, _ = w.Write([]byte("body"))
			}))
			defer srv.Close()
			c := New(srv.URL)

			status = 404
			assert.ErrorIs(t, call(c), ErrNotFound)

			status = 410
			err := call(c)
			assert.ErrorIs(t, err, ErrGone)
			var se *StatusError
			assert.False(t, errors.As(err, &se))

			for _, code := range []int{400, 503} {
				status = code
				err = call(c)
				require.ErrorAs(t, err, &se)
				assert.Equal(t, code, se.Status)
				assert.Equal(t, "body", se.Body)
				assert.NotErrorIs(t, err, ErrNotFound)
				assert.NotErrorIs(t, err, ErrGone)
			}
		})
	}
}

// Network reads the directory's /health. One that names none would leave a
// genesis on the wrong network, so that is an error.
func TestNetwork(t *testing.T) {
	status, body := 200, ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/health", r.URL.Path)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	c := New(srv.URL)

	body = `{"status":"ok","network":"const1","seq":4}`
	got, err := c.Network(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "const1", got)

	for _, bad := range []string{`{"status":"ok"}`, `{"network":""}`, `not json`} {
		body = bad
		_, err = c.Network(context.Background())
		assert.Error(t, err, bad)
	}
	status, body = 503, `{"network":"const1"}`
	_, err = c.Network(context.Background())
	assert.Error(t, err)
}

// ResolveLatest asks past a mirror's copy with Cache-Control: no-cache;
// Resolve does not.
func TestResolveLatestAsksForTheLatest(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Method+" "+r.URL.Path+" cc="+r.Header.Get("Cache-Control"))
		_, _ = w.Write([]byte(`{"id":"did:x:1"}`))
	}))
	defer srv.Close()
	c := New(srv.URL)

	doc, err := c.ResolveLatest(context.Background(), "did:x:1")
	require.NoError(t, err)
	assert.Equal(t, "did:x:1", doc.ID)
	_, err = c.Resolve(context.Background(), "did:x:1")
	require.NoError(t, err)
	assert.Equal(t, []string{"GET /did:x:1 cc=no-cache", "GET /did:x:1 cc="}, got)
}
