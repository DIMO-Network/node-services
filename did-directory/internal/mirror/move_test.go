package mirror_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/store/storetest"
	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A mirror replays a car's dimo_move, straight after an erasable sale, and
// serves the same /control as the central registry: the buyer's era with the
// moved commitment. A mirror that did not know the type would halt on it.
func TestMirrorReplaysMove(t *testing.T) {
	ctx := context.Background()
	st := storetest.Memory(t)
	c := newCentralOn(t, st)

	custody, buyer, buyerSecond := newKey(t), newKey(t), newKey(t)
	gen := sign(t, custody, &did.Operation{
		Type: did.OpTypeCreate, RotationKeys: []string{custody.did},
		AlsoKnownAs: []string{}, Services: map[string]did.Service{},
		ControlCommitment: commitment(t, "did:dimo:owner", 0),
	})
	car, err := did.DeriveFromGenesis(gen)
	require.NoError(t, err)
	head := c.submit(car, gen)

	now := time.Now().UTC().Truncate(time.Second)
	soldAt := now.Add(-time.Minute)
	head = c.submit(car, sign(t, custody, &did.Operation{
		Type: did.OpTypeTransfer, RotationKeys: []string{buyer.did}, AlsoKnownAs: []string{},
		Services: map[string]did.Service{
			control.PriorEraServiceID: {Type: control.PriorEraServiceType, Endpoint: control.PriorEraErasable},
		},
		ControlCommitment: commitment(t, "did:dimo:buyer", 1),
		EffectiveAt:       ptr(soldAt.Format(time.RFC3339)), Prev: &head,
	}))
	moved := commitment(t, "did:dimo:buyer-second-account", 1)
	c.submit(car, sign(t, buyer, &did.Operation{
		Type: did.OpTypeMove, RotationKeys: []string{buyerSecond.did}, AlsoKnownAs: []string{},
		Services: map[string]did.Service{}, ControlCommitment: moved,
		EffectiveAt: ptr(now.Format(time.RFC3339)), Prev: &head,
	}))

	mi := newMirror(t, c.srv.URL, nil)
	mi.sync()
	require.Nil(t, mi.m.Halted())
	seq, err := st.HeadSeq(ctx)
	require.NoError(t, err)
	assert.Equal(t, seq, mi.m.Applied(), "everything replayed")

	for _, route := range readRoutes {
		want, got := c.get("/"+car+route), mi.get("/"+car+route)
		require.Equal(t, http.StatusOK, got.status, "%s: %s", route, got.body)
		assert.Equal(t, want.body, got.body, route)
	}
	var s control.State
	require.NoError(t, json.Unmarshal([]byte(mi.get("/"+car+"/control").body), &s))
	require.Len(t, s.Eras, 2)
	assert.Equal(t, *moved, s.Eras[1].Commitment)
	assert.True(t, soldAt.Equal(*s.Eras[1].Start))
}
