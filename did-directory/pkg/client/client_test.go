package client

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTypedErrors(t *testing.T) {
	calls := map[string]func(c *Client) error{
		"Resolve":       func(c *Client) error { _, err := c.Resolve(context.Background(), "did:x:1"); return err },
		"ResolveLatest": func(c *Client) error { _, err := c.ResolveLatest(context.Background(), "did:x:1"); return err },
		"Control":       func(c *Client) error { _, err := c.Control(context.Background(), "did:x:1"); return err },
		"AuditLog":      func(c *Client) error { _, err := c.AuditLog(context.Background(), "did:x:1"); return err },
		"Data":          func(c *Client) error { _, err := c.Data(context.Background(), "did:x:1"); return err },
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

// Whoever wants to know why an operation was refused gets all that the directory says.
func TestSubmitGivesTheWholeRefusal(t *testing.T) {
	body := strings.Repeat("x", 2000)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	_, err := New(srv.URL).Submit(context.Background(), "did:x:1", &did.Operation{})
	assert.EqualError(t, err, "submit failed (status 409): "+body)
	var se *StatusError
	require.ErrorAs(t, err, &se)
	assert.Equal(t, StatusError{Status: http.StatusConflict, Body: body}, *se)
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

// Data reads back what an update set, so it asks past a mirror's copy.
func TestData(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/did:x:1/data", r.URL.Path)
		assert.Equal(t, "no-cache", r.Header.Get("Cache-Control"))
		_, _ = w.Write([]byte(`{"did":"did:x:1","cid":"Qm1","rotationKeys":["did:key:a"],"verificationMethods":{"signing":"did:key:b"},` +
			`"alsoKnownAs":["at://x"],"services":{"s":{"type":"T","endpoint":"e"}},"controlCommitment":null,` +
			`"pqCommits":["zQm1","zQm2"],"alg":"ES256","eras":[],"createdAt":"2027-01-02T03:04:05.000000Z"}`))
	}))
	defer srv.Close()
	got, err := New(srv.URL).Data(context.Background(), "did:x:1")
	require.NoError(t, err)
	assert.Equal(t, &DIDData{DID: "did:x:1", CID: "Qm1", RotationKeys: []string{"did:key:a"},
		VerificationMethods: map[string]string{"signing": "did:key:b"}, AlsoKnownAs: []string{"at://x"},
		Services: map[string]did.Service{"s": {Type: "T", Endpoint: "e"}}, PQCommits: []string{"zQm1", "zQm2"},
		Alg: "ES256", Eras: []control.Era{}, CreatedAt: "2027-01-02T03:04:05.000000Z"}, got)
}

// Only null means that there is no sunset. A directory that does not know it
// says "unknown", and one that says nothing about it does not know it either.
func TestSunset(t *testing.T) {
	status, body := 200, ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/health", r.URL.Path)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	c := New(srv.URL)

	body = `{"status":"ok","network":"prod","pqSunset":"2029-07-01T00:00:00Z"}`
	got, err := c.Sunset(context.Background())
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Equal(t, time.Date(2029, 7, 1, 0, 0, 0, 0, time.UTC), *got)

	body = `{"status":"ok","network":"prod","pqSunset":null}`
	got, err = c.Sunset(context.Background())
	require.NoError(t, err)
	assert.Nil(t, got)

	for _, body = range []string{`{"status":"ok","pqSunset":"unknown"}`, `{"status":"ok"}`} {
		_, err = c.Sunset(context.Background())
		assert.ErrorIs(t, err, ErrSunsetUnknown, body)
	}
	for _, body = range []string{`{"pqSunset":""}`, `{"pqSunset":"2029"}`, `{"pqSunset":1}`, `not json`} {
		_, err = c.Sunset(context.Background())
		assert.Error(t, err, body)
		assert.NotErrorIs(t, err, ErrSunsetUnknown, body)
	}
	status, body = 503, `{"error":"the registry's entries are not all in place"}`
	_, err = c.Sunset(context.Background())
	assert.ErrorContains(t, err, "not all in place")
	assert.ErrorContains(t, c.Health(context.Background()), "not all in place")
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
