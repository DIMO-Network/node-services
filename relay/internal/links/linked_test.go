package links

import (
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/DIMO-Network/node-services/relay/internal/metrics"
	"github.com/DIMO-Network/node-services/relay/internal/worldtest"
)

// The alerts count what the limits count, for each node and in all: a vehicle that
// never sends takes a place too, and one that is stopped takes none.
func TestSet_CountsWhatTheLimitsCount(t *testing.T) {
	metrics.Linked.Reset()
	w, s := worldtest.New(t), newStore(t)
	w.SetNodes(worldtest.Node{ID: "a", Hostname: "nodes.acme.com", ConnectCode: "c"})
	for n := range uint64(3) {
		connect(t, s, link(n+1, "a"))
	}
	require.NoError(t, s.StopOwner(t.Context(), connect(t, s, link(4, "a"))))
	connect(t, s, link(5, "b"))
	set, _ := newSet(t, w, s)
	of := func(node string) float64 { return testutil.ToFloat64(metrics.Linked.WithLabelValues(node)) }
	assert.Equal(t, 3.0, of("a"))
	assert.Equal(t, 1.0, of("b"))
	inAll := 0.0
	for _, state := range []string{"sending", "waiting-address", "elsewhere", unlisted} {
		inAll += testutil.ToFloat64(metrics.Links.WithLabelValues(state))
	}
	assert.Equal(t, 4.0, inAll)

	_, err := s.Delete(t.Context(), 5, did("fleet"), "")
	require.NoError(t, err)
	require.NoError(t, set.Reload(t.Context()))
	assert.Equal(t, 1, testutil.CollectAndCount(metrics.Linked), "a node without vehicles has no series")
}
