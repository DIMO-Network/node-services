package mirror_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A forwarded read goes to the upstream's host and nowhere else, whatever the
// request line says: the raw request URI must not reach the forward URL's
// authority ("GET @other.host/x" would otherwise make it
// http://upstream@other.host/x).
func TestForwardStaysOnTheUpstreamHost(t *testing.T) {
	c := newCentral(t)
	var hits atomic.Int64
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(`{"secret":"internal"}`))
	}))
	t.Cleanup(other.Close)
	otherHost := mustHost(t, other.URL)

	mi := newMirror(t, c.srv.URL, nil) // never synced: stale, so every read forwards
	for _, raw := range []string{
		"@" + otherHost + "/data",
		"@" + otherHost + "/x/control",
		"//" + otherHost + "/data",
		"http://" + otherHost + "/did:dimo:aaaaaaaaaaaaaaaaaaaaaaaa/data",
	} {
		req := httptest.NewRequest(http.MethodGet, "/placeholder", nil)
		req.RequestURI = raw
		resp, err := mi.app.Test(req, -1)
		if err != nil {
			continue // the server refuses the request line outright
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		assert.NotContains(t, string(body), "secret", raw)
	}
	assert.Zero(t, hits.Load(), "the mirror fetched from a host other than its upstream")
}

func mustHost(t *testing.T, raw string) string {
	t.Helper()
	u, err := url.Parse(raw)
	require.NoError(t, err)
	return u.Host
}

// A forward does not follow the upstream's redirects.
func TestForwardDoesNotFollowRedirects(t *testing.T) {
	var hits atomic.Int64
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits.Add(1) }))
	t.Cleanup(other.Close)
	redirecting := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusFound)
	}))
	t.Cleanup(redirecting.Close)

	mi := newMirror(t, redirecting.URL, nil)
	got := mi.get("/did:dimo:aaaaaaaaaaaaaaaaaaaaaaaa/data")
	assert.Equal(t, http.StatusFound, got.status)
	assert.Zero(t, hits.Load())
}
