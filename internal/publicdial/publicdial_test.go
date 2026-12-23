package publicdial

import (
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDial_RefusesPrivate(t *testing.T) {
	for _, a := range []string{
		"127.0.0.1", "10.1.2.3", "172.31.255.255", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "224.0.0.1", "255.255.255.255",
		"::1", "::", "fe80::1", "fd12::1", "ff02::1", "::ffff:10.0.0.1", "::ffff:169.254.169.254", "::127.0.0.1",
		"64:ff9b::a00:1", "64:ff9b:1::a00:1", "2002:a00:1::", "2001:0:a00:1::",
	} {
		assert.False(t, Public(netip.MustParseAddr(a)), a)
		conn, err := Dialer().DialContext(t.Context(), "tcp", net.JoinHostPort(a, "443"))
		if conn != nil {
			_ = conn.Close()
		}
		assert.ErrorIs(t, err, ErrNotPublic, a)
	}
	for _, a := range []string{"1.1.1.1", "100.63.255.255", "172.32.0.0", "2606:4700::6810:84e5", "::ffff:8.8.8.8"} {
		assert.True(t, Public(netip.MustParseAddr(a)), a)
	}
	assert.False(t, Public(netip.Addr{}))
}

func TestClient(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	c := Client(time.Second)
	//nolint:bodyclose // no response
	_, err := c.Get(srv.URL)
	require.ErrorIs(t, err, ErrNotPublic)
	require.Zero(t, hits.Load())

	c.Transport = http.DefaultTransport // past the dial check, a redirect still isn't followed
	resp, err := c.Get(srv.URL)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	assert.Equal(t, http.StatusTemporaryRedirect, resp.StatusCode)
	assert.EqualValues(t, 1, hits.Load())
}
