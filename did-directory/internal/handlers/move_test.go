package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// move is a dimo_move signed by signer: it commits commitment to the current
// era and hands custody to custody.
func move(t *testing.T, signer appKey, prev, custody, commitment string, at time.Time, services map[string]did.Service) *did.Operation {
	t.Helper()
	effectiveAt := at.UTC().Format(time.RFC3339)
	return signer.sign(t, &did.Operation{
		Type: did.OpTypeMove, RotationKeys: []string{custody}, AlsoKnownAs: []string{},
		Services: services, ControlCommitment: &commitment, EffectiveAt: &effectiveAt, Prev: &prev,
	})
}

func controlOf(t *testing.T, f *fixture, d string) control.State {
	t.Helper()
	status, body := f.get("/" + d + "/control")
	require.Equal(t, http.StatusOK, status, string(body))
	var st control.State
	require.NoError(t, json.Unmarshal(body, &st))
	return st
}

// A move is signed by the head's custody key, the old account's, and hands
// custody to the new account's key. The era stays; only its commitment
// changes. Every refusal is a 400 in the style of the other operations.
func TestSubmitMove(t *testing.T) {
	f := newFixture(t)
	old, next := newAppKey(t), newAppKey(t)
	carOp, car := carGenesis(t, old)
	status, body := f.postOp("/"+car, carOp)
	require.Equal(t, http.StatusOK, status, string(body))
	head := cidOf(t, body)
	now := time.Now()
	moved := commitmentFor(t, "did:dimo:second-account", 0)
	none := map[string]did.Service{}

	refused := map[string]struct {
		op   *did.Operation
		want string
	}{
		"signed by a key not in the head's rotationKeys": {move(t, next, head, next.did, moved, now, none), "invalid signature"},
		"the same commitment":                            {move(t, old, head, next.did, *carOp.ControlCommitment, now, none), "different controlCommitment"},
		"a stale effectiveAt":                            {move(t, old, head, next.did, moved, now.Add(-time.Hour), none), "within"},
		"a changed alsoKnownAs": {old.sign(t, &did.Operation{
			Type: did.OpTypeMove, RotationKeys: []string{next.did}, AlsoKnownAs: []string{"at://other"}, Services: none,
			ControlCommitment: &moved, EffectiveAt: strPtr(now.UTC().Format(time.RFC3339)), Prev: &head,
		}), "only rotate"},
		"the prior-era marker": {move(t, old, head, next.did, moved, now, map[string]did.Service{
			control.PriorEraServiceID: {Type: control.PriorEraServiceType, Endpoint: control.PriorEraErasable},
		}), control.PriorEraServiceID},
		"no effectiveAt": {old.sign(t, &did.Operation{
			Type: did.OpTypeMove, RotationKeys: []string{next.did}, AlsoKnownAs: []string{}, Services: none,
			ControlCommitment: &moved, Prev: &head,
		}), "effectiveAt is required"},
	}
	for label, c := range refused {
		t.Run(label, func(t *testing.T) {
			status, body := f.postOp("/"+car, c.op)
			assert.Equal(t, http.StatusBadRequest, status, string(body))
			assert.Contains(t, string(body), c.want)
		})
	}
	before := controlOf(t, f, car)
	require.Len(t, before.Eras, 1)
	assert.Equal(t, *carOp.ControlCommitment, before.Eras[0].Commitment, "nothing refused landed")

	status, body = f.postOp("/"+car, move(t, old, head, next.did, moved, now, none))
	require.Equal(t, http.StatusOK, status, string(body))
	head = cidOf(t, body)

	st := controlOf(t, f, car)
	require.Len(t, st.Eras, 1, "a move starts no era")
	assert.Equal(t, uint64(0), st.Eras[0].Number)
	assert.Nil(t, st.Eras[0].Start)
	assert.Nil(t, st.Eras[0].End)
	assert.Equal(t, moved, st.Eras[0].Commitment)

	status, body = f.get("/" + car)
	require.Equal(t, http.StatusOK, status, string(body))
	var doc did.DIDDocument
	require.NoError(t, json.Unmarshal(body, &doc))
	require.NotNil(t, doc.DimoControl)
	assert.Equal(t, uint64(0), doc.DimoControl.Era)
	assert.Equal(t, moved, doc.DimoControl.ControlCommitment)

	// Custody rotated: the old account's key no longer signs, the new one does.
	again := commitmentFor(t, "did:dimo:owner", 0)
	status, body = f.postOp("/"+car, move(t, old, head, old.did, again, now, none))
	assert.Equal(t, http.StatusBadRequest, status, string(body))
	assert.Contains(t, string(body), "invalid signature")
	status, body = f.postOp("/"+car, move(t, next, head, old.did, again, now, none))
	require.Equal(t, http.StatusOK, status, string(body))
	assert.Equal(t, again, controlOf(t, f, car).Eras[0].Commitment)
}

// A move straight after an erasable transfer: the head carries the prior-era
// marker and the move does not, which is accepted. The buyer's later hard
// delete walks back through the sale the seller consented to, as it would
// have without the move.
func TestSubmitMoveAfterErasableTransfer(t *testing.T) {
	f := newFixture(t)
	seller, buyer, buyerSecond := newAppKey(t), newAppKey(t), newAppKey(t)
	carOp, car := carGenesis(t, seller)
	status, body := f.postOp("/"+car, carOp)
	require.Equal(t, http.StatusOK, status, string(body))
	head := cidOf(t, body)

	now := time.Now().UTC().Truncate(time.Second)
	soldAt := now.Add(-time.Minute).Format(time.RFC3339)
	marker := map[string]did.Service{control.PriorEraServiceID: {Type: control.PriorEraServiceType, Endpoint: control.PriorEraErasable}}
	status, body = f.postOp("/"+car, seller.sign(t, &did.Operation{
		Type: did.OpTypeTransfer, RotationKeys: []string{buyer.did}, AlsoKnownAs: []string{}, Services: marker,
		ControlCommitment: strPtr(commitmentFor(t, "did:dimo:buyer", 1)), EffectiveAt: &soldAt, Prev: &head,
	}))
	require.Equal(t, http.StatusOK, status, string(body))
	head = cidOf(t, body)

	moved := commitmentFor(t, "did:dimo:buyer-second-account", 1)
	status, body = f.postOp("/"+car, move(t, buyer, head, buyerSecond.did, moved, now, map[string]did.Service{}))
	require.Equal(t, http.StatusOK, status, string(body))
	head = cidOf(t, body)

	st := controlOf(t, f, car)
	require.Len(t, st.Eras, 2)
	assert.Equal(t, uint64(1), st.Eras[1].Number)
	assert.Equal(t, soldAt, st.Eras[1].Start.Format(time.RFC3339), "the era still starts at the sale")
	assert.Equal(t, moved, st.Eras[1].Commitment)

	status, body = f.postOp("/"+car, tombstone(buyerSecond, t, head, deleteMarker(control.DeleteModeHard)))
	require.Equal(t, http.StatusOK, status, string(body))
	st = controlOf(t, f, car)
	assert.True(t, st.HardDeleted)
	assert.Nil(t, st.HardDeletedFrom, "the walk crossed the erasable sale: the whole history")
}

// A move never commits a commitment the car's log has held: not the era's
// own earlier ones, which a move back would make verify again for an old
// opening its holder still keeps, and not another era's. Submission and
// replay both refuse it; a fresh commitment for the same account is fine.
func TestSubmitMoveRefusesACommitmentTheLogHeld(t *testing.T) {
	f := newFixture(t)
	seller, first, second, third := newAppKey(t), newAppKey(t), newAppKey(t), newAppKey(t)
	carOp, car := carGenesis(t, seller)
	status, body := f.postOp("/"+car, carOp)
	require.Equal(t, http.StatusOK, status, string(body))
	head := cidOf(t, body)
	none := map[string]did.Service{}
	now := time.Now().UTC().Truncate(time.Second)

	// The seller sells to the buyer's first account: era 1, commitment c1.
	soldAt := now.Add(-2 * time.Minute).Format(time.RFC3339)
	c1 := commitmentFor(t, "did:dimo:buyer", 1)
	status, body = f.postOp("/"+car, seller.sign(t, &did.Operation{
		Type: did.OpTypeTransfer, RotationKeys: []string{first.did}, AlsoKnownAs: []string{}, Services: none,
		ControlCommitment: &c1, EffectiveAt: &soldAt, Prev: &head,
	}))
	require.Equal(t, http.StatusOK, status, string(body))
	head = cidOf(t, body)

	// The buyer moves the car to its second account: era 1 now holds c2.
	c2 := commitmentFor(t, "did:dimo:buyer-second", 1)
	status, body = f.postOp("/"+car, move(t, first, head, second.did, c2, now.Add(-time.Minute), none))
	require.Equal(t, http.StatusOK, status, string(body))
	head = cidOf(t, body)

	refused := map[string]string{
		"the era's earlier commitment (a move back to the first account's opening)": c1,
		"another era's commitment (the seller's genesis one)":                       *carOp.ControlCommitment,
	}
	for label, c := range refused {
		t.Run(label, func(t *testing.T) {
			op := move(t, second, head, third.did, c, now, none)
			status, body := f.postOp("/"+car, op)
			assert.Equal(t, http.StatusBadRequest, status, string(body))
			assert.Contains(t, string(body), "invalid transition")
			assert.Contains(t, string(body), "already held")

			// A mirror holds stored history to the same rule.
			_, err := NewValidator(f.st, did.NetworkProd, 0).CheckReplay(context.Background(), car, op, now, nil)
			rej, ok := IsRejection(err)
			require.True(t, ok, "%v", err)
			assert.Equal(t, http.StatusBadRequest, rej.Status)
		})
	}
	assert.Equal(t, c2, controlOf(t, f, car).Eras[1].Commitment, "nothing refused landed")

	// A fresh commitment for the first account moves the car back.
	back := commitmentFor(t, "did:dimo:buyer", 1)
	status, body = f.postOp("/"+car, move(t, second, head, first.did, back, now, none))
	require.Equal(t, http.StatusOK, status, string(body))
	assert.Equal(t, back, controlOf(t, f, car).Eras[1].Commitment)
}
