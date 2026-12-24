package nodes

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestList(t *testing.T) {
	var body string
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	now := time.Now()
	l := &List{URL: srv.URL, HTTP: srv.Client(), Now: func() time.Time { return now }}
	assert.False(t, l.Loaded())

	body = `[{"id":"a","hostname":"nodes.acme.com","connectCode":"c1"},{"id":"b","hostname":"b.z.example","connectCode":"c2"}]`
	require.NoError(t, l.Refresh(t.Context()))
	n, ok := l.Get("a")
	require.True(t, ok)
	assert.Equal(t, "https://nodes.acme.com", n.Address())
	assert.Len(t, l.All(), 2)

	// node-control down, or answering rubbish, changes nothing.
	now = now.Add(time.Hour)
	for _, bad := range []struct {
		status int
		body   string
	}{{500, "[]"}, {200, "{"}, {200, "null"}, {200, "{}"}, {200, "[" + strings.Repeat(" ", maxList) + "]"}} {
		status, body = bad.status, bad.body
		assert.Error(t, l.Refresh(t.Context()), body[:min(9, len(body))])
		assert.Len(t, l.All(), 2)
	}
	age, ok := l.Age()
	assert.True(t, ok)
	assert.Equal(t, time.Hour, age)

	// A list that makes no sense, or an entry of it, is logged without the codes.
	for _, bad := range []string{`[{"id":"q","hostname":"Q","connectCode":"s3cret"}]`, `[{"id":7,"hostname":"q","connectCode":"s3cret"}]`, `[{"id":"q","connectCode":"s3cret"`, `"s3cret"`, `[{"id":"q","connectCode":"s3cret" s3cret`} {
		status, body = 200, bad
		err := (&List{URL: srv.URL, HTTP: srv.Client(), Now: time.Now}).Refresh(t.Context())
		require.Error(t, err, bad)
		assert.NotContains(t, err.Error(), "s3cret")
	}

	// One bad entry costs only itself.
	status = 200
	b, _ := json.Marshal([]Info{{"a", "nodes.acme.com", "c1"}, {"x", "Nodes.acme.com", "c"}, {"y", "10.0.0.1", "c"}, {"z", "z.example/x", "c"}, {"w", "w.example", ""}, {"../v", "v.example", "c"}, {"a", "again.example", "c"}})
	body = string(b)
	assert.Error(t, l.Refresh(t.Context()))
	assert.Equal(t, []Info{{"a", "nodes.acme.com", "c1"}}, l.All())
	assert.True(t, l.Named("w"), "it is on the list, if not as it should be")
	assert.False(t, l.Named("b"))
	_, listed := l.Get("b")
	last, ok := l.Last("b")
	assert.False(t, listed)
	assert.True(t, ok)
	assert.Equal(t, "b.z.example", last.Hostname)

	body = `[]`
	require.NoError(t, l.Refresh(t.Context()))
	assert.Empty(t, l.All())
}

func TestHostOf(t *testing.T) {
	assert.Equal(t, "nodes.acme.com", HostOf("https://nodes.acme.com"))
	for _, bad := range []string{"", "nodes.acme.com", "http://nodes.acme.com", "HTTPS://nodes.acme.com", "https://nodes.acme.com/", "https://nodes.acme.com:443",
		"https://Nodes.acme.com", "https://nodes.acme.com/x", "https://u@nodes.acme.com", "https://nodes.acme.com?x", "https://nodes.acme.com#x", "https://10.0.0.1",
		"https://localhost", "https://-a.com", "https://nodes.acme.com ", "https://nodes.acme.com\n", "https://" + strings.Repeat("a.", 130) + "com"} {
		assert.Empty(t, HostOf(bad), bad)
	}
}
