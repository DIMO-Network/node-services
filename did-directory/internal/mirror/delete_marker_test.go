package mirror_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/store"
	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func hardMarker() map[string]did.Service {
	return map[string]did.Service{control.DeleteServiceID: {Type: control.DeleteServiceType, Endpoint: control.DeleteModeHard}}
}

// A mirror replays a car's hard tombstone and serves the same /control as the
// central registry: hardDeleted, and hardDeletedFrom where the walk stops,
// which for a car sold with no marker (protected) is the sale. A marker the
// registry would refuse today, stored by one that predates the rule, replays
// as well and reads as a plain tombstone.
func TestMirrorReplaysHardTombstone(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	c := newCentralOn(t, st)

	now := time.Now().UTC().Truncate(time.Second)
	newCar := func() (key, string, string) {
		custody := newKey(t)
		gen := sign(t, custody, &did.Operation{
			Type: did.OpTypeCreate, RotationKeys: []string{custody.did},
			AlsoKnownAs: []string{}, Services: map[string]did.Service{},
			ControlCommitment: commitment(t, "did:dimo:owner", 0),
		})
		car, err := did.DeriveFromGenesis(gen)
		require.NoError(t, err)
		return custody, car, c.submit(car, gen)
	}

	// Never sold, then hard-deleted.
	custody, kept, head := newCar()
	c.submit(kept, sign(t, custody, &did.Operation{
		Type: did.OpTypeTombstone, Services: hardMarker(),
		EffectiveAt: ptr(now.Format(time.RFC3339)), Prev: &head,
	}))

	// Sold, then hard-deleted by the buyer.
	custody, sold, head := newCar()
	buyer := newKey(t)
	soldAt := now.Add(-time.Minute)
	head = c.submit(sold, sign(t, custody, &did.Operation{
		Type: did.OpTypeTransfer, RotationKeys: []string{buyer.did},
		ControlCommitment: commitment(t, "did:dimo:buyer", 1),
		EffectiveAt:       ptr(soldAt.Format(time.RFC3339)), Prev: &head,
	}))
	c.submit(sold, sign(t, buyer, &did.Operation{
		Type: did.OpTypeTombstone, Services: hardMarker(),
		EffectiveAt: ptr(now.Format(time.RFC3339)), Prev: &head,
	}))

	// A marker beside another service, which the registry refuses now, as a
	// registry from before the rule stored it.
	custody, preRule, head := newCar()
	bad := sign(t, custody, &did.Operation{
		Type: did.OpTypeTombstone,
		Services: map[string]did.Service{
			control.DeleteServiceID: {Type: control.DeleteServiceType, Endpoint: control.DeleteModeHard},
			"x":                     {Type: "Other", Endpoint: "y"},
		},
		EffectiveAt: ptr(now.Format(time.RFC3339)), Prev: &head,
	})
	body, err := json.Marshal(bad)
	require.NoError(t, err)
	resp, err := http.Post(c.srv.URL+"/"+preRule, "application/json", bytes.NewReader(body))
	require.NoError(t, err)
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, "a new submission is refused: %s", raw)
	cid, err := did.ComputeCID(bad)
	require.NoError(t, err)
	_, err = st.AppendAfter(ctx, preRule, head, cid, bad)
	require.NoError(t, err)

	mi := newMirror(t, c.srv.URL, nil)
	mi.sync()
	require.Nil(t, mi.m.Halted())
	seq, err := st.HeadSeq(ctx)
	require.NoError(t, err)
	assert.Equal(t, seq, mi.m.Applied(), "everything replayed")

	read := func(d string) (string, control.State) {
		t.Helper()
		want, got := c.get("/"+d+"/control"), mi.get("/"+d+"/control")
		require.Equal(t, http.StatusOK, got.status, got.body)
		assert.Equal(t, want.body, got.body, d)
		var s control.State
		require.NoError(t, json.Unmarshal([]byte(got.body), &s))
		return got.body, s
	}

	body2, s := read(kept)
	assert.True(t, s.Deactivated)
	assert.True(t, s.HardDeleted, body2)
	assert.Nil(t, s.HardDeletedFrom, body2)

	body2, s = read(sold)
	assert.True(t, s.HardDeleted, body2)
	require.NotNil(t, s.HardDeletedFrom, body2)
	assert.True(t, soldAt.Equal(*s.HardDeletedFrom), body2)
	assert.Contains(t, body2, `"hardDeletedFrom":"`+soldAt.Format(time.RFC3339)+`"`)

	body2, s = read(preRule)
	assert.True(t, s.Deactivated)
	assert.False(t, s.HardDeleted, body2)
}
