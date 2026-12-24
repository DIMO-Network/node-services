package nodes

import (
	"context"
	"encoding/json"
	"errors"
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

// kept is what outlives the pods, in memory.
type kept struct {
	list []byte
	at   time.Time
	now  func() time.Time
	err  error
}

func (k *kept) KeepNodes(_ context.Context, list []byte, age time.Duration) error {
	if k.err == nil {
		k.list, k.at = list, k.now().Add(-age)
	}
	return k.err
}

func (k *kept) KeptNodes(context.Context) ([]byte, time.Duration, error) {
	return k.list, k.now().Sub(k.at), k.err
}

// A pod that starts while node-control is down goes by the last answer another pod
// got, for as long as Kafka keeps the data.
func TestList_Kept(t *testing.T) {
	var body string // "" is down
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if body == "" {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	now := time.Now()
	clock := func() time.Time { return now }
	k := &kept{now: clock}
	starts := func() *List { return &List{URL: srv.URL, HTTP: srv.Client(), Now: clock, Kept: k} }
	knows := func(l *List, age time.Duration, hosts ...string) {
		t.Helper()
		assert.Equal(t, len(hosts) > 0, l.Loaded())
		got := []string{}
		for _, n := range l.All() {
			got = append(got, n.Hostname)
		}
		assert.ElementsMatch(t, hosts, got)
		is, ok := l.Age()
		assert.Equal(t, age >= 0, ok)
		if ok {
			assert.Equal(t, age, is)
		}
	}

	first := starts()
	require.ErrorContains(t, first.Refresh(t.Context()), "no node list is kept")
	knows(first, -1)
	body = `[{"id":"a","hostname":"nodes.acme.com","connectCode":"s3cret"},{"id":"x","hostname":"X","connectCode":"s3cret"}]`
	require.ErrorContains(t, first.Refresh(t.Context()), "left out x")
	assert.JSONEq(t, `[{"id":"a","hostname":"nodes.acme.com"}]`, string(k.list), "what makes no sense stays out, and so do the codes")

	body = ""
	now = now.Add(time.Hour)
	pod := starts()
	require.ErrorContains(t, pod.Refresh(t.Context()), "which is 1h0m0s old")
	knows(pod, time.Hour, "nodes.acme.com") // the age is that of node-control's answer
	assert.False(t, pod.Answered())
	require.Error(t, first.Refresh(t.Context()))
	assert.True(t, first.Answered())
	assert.Equal(t, now.Add(-time.Hour), k.at, "no answer, nothing to keep")

	// Another pod's later answer, a database that is away, and one that has nothing.
	k.list, k.at = []byte(`[{"id":"a","hostname":"nodes.acme.com"},{"id":"b","hostname":"b.example"},{"id":"c","hostname":"10.0.0.1"},{"id":"../d","hostname":"d.example"}]`), now
	require.Error(t, pod.Refresh(t.Context()))
	knows(pod, 0, "nodes.acme.com", "b.example")
	k.err = errors.New("away")
	now = now.Add(time.Minute)
	require.ErrorContains(t, pod.Refresh(t.Context()), "away")
	knows(pod, time.Minute, "nodes.acme.com", "b.example")
	k.err = nil
	for _, bad := range []string{"null", "{}", `"x"`, `[{"id":7}]`, `[`} {
		k.list = []byte(bad)
		require.ErrorContains(t, pod.Refresh(t.Context()), "not a list", bad)
		knows(pod, -1)
	}
	k.list = []byte(`[{"id":"a","hostname":"nodes.acme.com"}]`)
	require.Error(t, pod.Refresh(t.Context()))
	knows(pod, time.Minute, "nodes.acme.com")

	// Too old: nothing is sent by it, and its age is still told, for the alert.
	now = k.at.Add(MaxKept)
	require.Error(t, pod.Refresh(t.Context()))
	knows(pod, MaxKept, "nodes.acme.com")
	now = now.Add(time.Second)
	require.ErrorContains(t, pod.Refresh(t.Context()), "too old")
	knows(pod, MaxKept+time.Second)
	last, ok := pod.Last("a")
	assert.True(t, ok, "what a delivery has in hand isn't passed over")
	assert.Equal(t, "nodes.acme.com", last.Hostname)
	require.Error(t, first.Refresh(t.Context()))
	knows(first, 73*time.Hour+time.Second, "nodes.acme.com") // it goes on, as ever

	// An operator deleted it.
	now, k.list = k.at.Add(time.Hour), nil
	require.Error(t, pod.Refresh(t.Context()))
	knows(pod, -1)

	// node-control is back. From then on the pod goes by its own answers.
	body = `[{"id":"b","hostname":"b.example","connectCode":"c"}]`
	require.NoError(t, pod.Refresh(t.Context()))
	assert.JSONEq(t, `[{"id":"b","hostname":"b.example"}]`, string(k.list))
	body, k.list = "", []byte(`[]`)
	require.Error(t, pod.Refresh(t.Context()))
	knows(pod, 0, "b.example")

	// It lists no node, and that is kept as the pods took it.
	body = `[]`
	require.NoError(t, pod.Refresh(t.Context()))
	assert.Equal(t, `[]`, string(k.list))
	body, k.err = `[{"id":"b","hostname":"b.example","connectCode":"c"}]`, errors.New("away")
	require.ErrorContains(t, pod.Refresh(t.Context()), "away")
	knows(pod, 0, "b.example") // it isn't kept, and used all the same
}
