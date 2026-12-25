package orghost

import (
	"context"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/orghost/store"
	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Whether the directory is asked decides how fast an answer comes. A question that
// a reading was the reason for changes that for nobody else's: not for the app of a
// former owner, which still has the history of its time, nor for anybody without a
// grant, nor on the routes that anybody may ask about a car.
func TestBackgroundQuestionsAreNotFelt(t *testing.T) {
	h := newHost(t, store.NewMemoryStore())
	org := newOrgDID()
	car := carOf(org)
	h.fleet(org)
	status, body := h.do(http.MethodPut, "/orgs/"+org+"/"+delegation.CollectionDelegation+"/insurer", org, delegation.Record{
		Type: delegation.TypeDelegation, From: org, To: insurer, Covers: delegation.Covers{Vehicle: car}, Abilities: []string{"telemetry:read"},
		Validity: delegation.Window{From: tp(day(1))}, Redelegate: delegation.Redelegate{Mode: delegation.RedelegateNone}, CreatedAt: day(1),
	})
	require.Equal(t, http.StatusCreated, status, body)
	h.sell(car, day(13))
	h.clock = day(14)
	grant := "/orgs/" + org + "/delegations/insurer"
	get := func(path string) int { status, _ := h.do(http.MethodGet, path, insurer, nil); return status }
	afterReading := func() {
		t.Helper()
		status, body := h.do(http.MethodPost, "/authorize", dauthDID, AuthorizeRequest{
			AnyGrant: true, Caller: insurer, Vehicle: car, Abilities: []string{"telemetry:read"}, Background: true,
		})
		require.Equal(t, http.StatusOK, status, body)
	}
	reads := func(do func()) int {
		before := h.directory.calls
		do()
		return h.directory.calls - before
	}

	for name, q := range map[string]struct {
		want int
		ask  func() int
	}{
		"the seller's app, any grant": {200, func() int { s, _ := h.authorizeAny(insurer, car, "telemetry:read"); return s }},
		"the seller's app, by its grant": {200, func() int {
			s, _ := h.do(http.MethodPost, "/authorize", dauthDID, AuthorizeRequest{
				URI: "at://" + org + "/" + delegation.CollectionDelegation + "/insurer", Caller: insurer, Vehicle: car, Abilities: []string{"telemetry:read"},
			})
			return s
		}},
		"no grant":                  {403, func() int { s, _ := h.authorizeAny("did:dimo:stranger", car, "telemetry:read"); return s }},
		"/me/delegations":           {200, func() int { return get("/me/delegations?vehicle=" + car) }},
		"a proof":                   {200, func() int { return get(grant + "/proof?vehicle=" + car) }},
		"the vehicles of a grant":   {200, func() int { return get(grant + "/vehicles") }},
		"an ability it has no more": {403, func() int { s, _ := h.authorizeAny(insurer, car, "location:precise"); return s }},
	} {
		t.Run(name, func(t *testing.T) {
			h.clock = h.clock.Add(time.Hour)
			cold := reads(func() { require.Equal(t, q.want, q.ask()) })
			require.Equal(t, 1, cold)
			assert.Zero(t, reads(func() { q.ask() }), "people's questions share what is remembered")

			h.clock = h.clock.Add(time.Hour)
			require.Equal(t, 1, reads(afterReading))
			require.Zero(t, reads(afterReading), "remembered for the next reading")
			assert.Equal(t, cold, reads(func() { require.Equal(t, q.want, q.ask()) }), "a reading's question is felt")
		})
	}
}

// A node can mark its questions as it likes, and finds only its own that way.
func TestBackgroundQuestionsAreTheNodesOwn(t *testing.T) {
	var buf lockedBuffer
	h := newLimitedHost(t, &buf)
	const car = "did:dimo:onecar"
	reads := func(token string, background bool) int {
		t.Helper()
		before := h.directory.calls
		status, body := h.raw(http.MethodPost, "/authorize", token, fmt.Sprintf(`{"caller":%q,"vehicle":%q,"abilities":["telemetry:read"],"background":%t}`, renter, car, background))
		require.Equal(t, http.StatusForbidden, status, body)
		return h.directory.calls - before
	}
	assert.Equal(t, 1, reads(h.static(), true), "DIMO's own issuers")
	assert.Equal(t, 1, reads(h.node("n1", din1DID), true), "a node doesn't find theirs")
	assert.Equal(t, 0, reads(h.node("n1", "did:dimo:vt1"), true), "the node's DIDs share")
	assert.Equal(t, 1, reads(h.node("n2", "did:dimo:din2"), true), "another node doesn't")
	assert.Equal(t, 1, reads(h.node("n1", din1DID), false), "nor do people, at the same node")
	assert.Equal(t, 0, reads(h.static(), false), "who share theirs with everybody")
	assert.Equal(t, 0, reads(h.static(), true))
}

// Background questions about any number of vehicles push out nobody's answers but
// other background ones.
func TestBackgroundQuestionsPushOutNoOthers(t *testing.T) {
	dir := &fakeDirectory{}
	r := &Resolver{Store: store.NewMemoryStore(), Control: dir, Now: newTestClock().now}
	ask := func(ctx context.Context, i int) {
		_, err := r.ControlState(ctx, fmt.Sprintf("did:dimo:v%d", i))
		require.NoError(t, err)
	}
	for i := range 100 {
		ask(t.Context(), i)
	}
	background := t.Context()
	asBackground(func(k, v any) { background = context.WithValue(background, k, v) }, "n1")
	for i := range 2*maxCachedControls + 5 {
		ask(background, i)
		require.LessOrEqual(t, len(r.background), maxCachedControls)
	}
	calls := dir.calls
	for i := range 100 {
		ask(t.Context(), i)
	}
	assert.Equal(t, calls, dir.calls)
}
