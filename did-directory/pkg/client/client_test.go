package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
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

// A server that uses the client hears at once that the directory is busy. Whoever says how
// to wait has the same request sent again.
func TestWaitWhenBusy(t *testing.T) {
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(b))
		if len(bodies)%3 != 0 {
			w.Header().Set("Retry-After", "7")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = w.Write([]byte(`{"did":"did:x:1"}`))
	}))
	defer srv.Close()
	c := New(srv.URL)
	_, err := c.Submit(t.Context(), "did:x:1", &did.Operation{Type: "x"})
	var se *StatusError
	require.ErrorAs(t, err, &se)
	assert.Equal(t, http.StatusTooManyRequests, se.Status)
	require.Len(t, bodies, 1)

	bodies = nil
	var asked []string
	c.WaitWhenBusy(func(_ context.Context, try, status int, header http.Header) (bool, error) {
		asked = append(asked, fmt.Sprintf("%d %d %s", try, status, header.Get("Retry-After")))
		return status == http.StatusTooManyRequests, nil
	})
	_, err = c.Submit(t.Context(), "did:x:1", &did.Operation{Type: "x"})
	require.NoError(t, err)
	assert.Equal(t, []string{"1 429 7", "2 429 7", "3 200 "}, []string{asked[0], asked[1], asked[2]})
	require.Len(t, bodies, 3)
	assert.NotEmpty(t, bodies[0])
	assert.Equal(t, bodies[0], bodies[2])

	bodies = nil
	c.WaitWhenBusy(func(context.Context, int, int, http.Header) (bool, error) { return false, context.Canceled })
	_, err = c.Control(t.Context(), "did:x:1")
	assert.ErrorIs(t, err, context.Canceled)
	assert.Len(t, bodies, 1)
}
