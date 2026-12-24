package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/store"
	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func deleteMarker(mode string) map[string]did.Service {
	return map[string]did.Service{control.DeleteServiceID: {Type: control.DeleteServiceType, Endpoint: mode}}
}

// carGenesis is a car: a custody rotation key and a control commitment.
func carGenesis(t *testing.T, k appKey) (*did.Operation, string) {
	t.Helper()
	op := k.sign(t, &did.Operation{
		Type: did.OpTypeCreate, RotationKeys: []string{k.did}, AlsoKnownAs: []string{},
		Services: map[string]did.Service{}, ControlCommitment: strPtr(commitmentFor(t, "did:dimo:owner", 0)),
	})
	d, err := did.DeriveFromGenesis(op)
	require.NoError(t, err)
	return op, d
}

func cidOf(t *testing.T, body []byte) string {
	t.Helper()
	var out struct {
		CID string `json:"cid"`
	}
	require.NoError(t, json.Unmarshal(body, &out))
	require.NotEmpty(t, out.CID, string(body))
	return out.CID
}

func tombstone(k appKey, t *testing.T, prev string, services map[string]did.Service) *did.Operation {
	t.Helper()
	at := time.Now().UTC().Format(time.RFC3339)
	return k.sign(t, &did.Operation{Type: did.OpTypeTombstone, Services: services, EffectiveAt: &at, Prev: &prev})
}

// The marker is checked when the directory accepts a new operation: a car's
// tombstone may carry it alone, with endpoint soft or hard, and nothing else
// may use its id or its type. Each refusal is a 400 in the existing style;
// the accepted markers resolve on /control.
func TestSubmitDeleteMarker(t *testing.T) {
	f := newFixture(t)

	ck := newAppKey(t)
	carOp, car := carGenesis(t, ck)
	status, body := f.postOp("/"+car, carOp)
	require.Equal(t, http.StatusOK, status, string(body))
	carHead := cidOf(t, body)

	pk := newAppKey(t)
	personOp, person := pk.genesis(t, map[string]did.Service{})
	status, body = f.postOp("/"+person, personOp)
	require.Equal(t, http.StatusOK, status, string(body))
	personHead := cidOf(t, body)

	at := time.Now().UTC().Format(time.RFC3339)
	other := did.Service{Type: "DimoOrgHost", Endpoint: "https://h.example"}
	refused := map[string]struct {
		did, kind string
		op        *did.Operation
	}{
		"endpoint HARD":           {car, "update", tombstone(ck, t, carHead, deleteMarker("HARD"))},
		"endpoint erase":          {car, "update", tombstone(ck, t, carHead, deleteMarker("erase"))},
		"empty endpoint":          {car, "update", tombstone(ck, t, carHead, deleteMarker(""))},
		"padded endpoint":         {car, "update", tombstone(ck, t, carHead, deleteMarker("hard "))},
		"other type":              {car, "update", tombstone(ck, t, carHead, map[string]did.Service{control.DeleteServiceID: {Type: "Other", Endpoint: "hard"}})},
		"type under another id":   {car, "update", tombstone(ck, t, carHead, map[string]did.Service{"delete": {Type: control.DeleteServiceType, Endpoint: "hard"}})},
		"beside another service":  {car, "update", tombstone(ck, t, carHead, map[string]did.Service{control.DeleteServiceID: {Type: control.DeleteServiceType, Endpoint: "hard"}, "dimo_org_host": other})},
		"on a person's tombstone": {person, "update", tombstone(pk, t, personHead, deleteMarker("hard"))},
		"the id on a person's update": {person, "update", pk.sign(t, &did.Operation{
			Type: did.OpTypeCreate, RotationKeys: []string{pk.did}, VerificationMethods: map[string]string{"signing": pk.did},
			AlsoKnownAs: []string{}, Services: deleteMarker("soft"), Prev: &personHead,
		})},
		"the type on a person's update": {person, "update", pk.sign(t, &did.Operation{
			Type: did.OpTypeCreate, RotationKeys: []string{pk.did}, VerificationMethods: map[string]string{"signing": pk.did},
			AlsoKnownAs: []string{}, Services: map[string]did.Service{"x": {Type: control.DeleteServiceType, Endpoint: "soft"}}, Prev: &personHead,
		})},
		"on a car's plc update": {car, "update", ck.sign(t, &did.Operation{
			Type: did.OpTypeCreate, RotationKeys: []string{ck.did}, AlsoKnownAs: []string{},
			Services: deleteMarker("hard"), ControlCommitment: carOp.ControlCommitment, Prev: &carHead,
		})},
		"on a transfer": {car, "update", ck.sign(t, &did.Operation{
			Type: did.OpTypeTransfer, RotationKeys: []string{ck.did}, AlsoKnownAs: []string{},
			Services: deleteMarker("hard"), ControlCommitment: strPtr(commitmentFor(t, "did:dimo:buyer", 1)),
			EffectiveAt: &at, Prev: &carHead,
		})},
	}
	for label, c := range refused {
		t.Run(label, func(t *testing.T) {
			status, body := f.postOp("/"+c.did, c.op)
			assert.Equal(t, http.StatusBadRequest, status, string(body))
			assert.Contains(t, string(body), "invalid "+c.kind+" operation")
			assert.Contains(t, string(body), control.DeleteServiceID)
		})
	}

	t.Run("on a genesis", func(t *testing.T) {
		op, d := newAppKey(t).genesis(t, deleteMarker("hard"))
		status, body := f.postOp("/"+d, op)
		assert.Equal(t, http.StatusBadRequest, status, string(body))
		assert.Contains(t, string(body), "invalid create operation")
	})

	// Nothing above landed: the heads are unchanged.
	status, body = f.get("/" + car + "/control")
	require.Equal(t, http.StatusOK, status)
	assert.NotContains(t, string(body), "deactivated")

	// The accepted shapes: a plain tombstone, soft, and hard.
	for _, c := range []struct {
		label    string
		services map[string]did.Service
		hard     bool
	}{
		{"plain", map[string]did.Service{}, false},
		{"soft", deleteMarker(control.DeleteModeSoft), false},
		{"hard", deleteMarker(control.DeleteModeHard), true},
	} {
		t.Run("accepts "+c.label, func(t *testing.T) {
			k := newAppKey(t)
			op, d := carGenesis(t, k)
			status, body := f.postOp("/"+d, op)
			require.Equal(t, http.StatusOK, status, string(body))
			status, body = f.postOp("/"+d, tombstone(k, t, cidOf(t, body), c.services))
			require.Equal(t, http.StatusOK, status, string(body))

			status, body = f.get("/" + d + "/control")
			require.Equal(t, http.StatusOK, status)
			var st control.State
			require.NoError(t, json.Unmarshal(body, &st))
			assert.True(t, st.Deactivated)
			assert.Equal(t, c.hard, st.HardDeleted, string(body))
			assert.Nil(t, st.HardDeletedFrom, "the genesis era has no start")
			if !c.hard {
				assert.NotContains(t, string(body), "hardDeleted")
			}
		})
	}

	// A person's tombstone with no marker is unchanged.
	status, body = f.postOp("/"+person, tombstone(pk, t, personHead, map[string]did.Service{}))
	assert.Equal(t, http.StatusOK, status, string(body))
}

// The marker rules are rules for new operations: a mirror replaying history
// (CheckReplay) does not run them, as it does not run the app profile's, and
// resolution reads anything they would refuse as a plain tombstone.
func TestReplayIgnoresMarkerRules(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	v := NewValidator(st, did.NetworkProd, 0)

	land := func(d string, op *did.Operation, prev string) string {
		t.Helper()
		acc, err := v.CheckReplay(ctx, d, op, time.Now())
		require.NoError(t, err)
		_, err = st.AppendAfter(ctx, d, prev, acc.CID, op)
		require.NoError(t, err)
		return acc.CID
	}

	// A genesis that carries the marker.
	gk := newAppKey(t)
	gen, gd := gk.genesis(t, deleteMarker("hard"))
	_, err := v.CheckSubmission(ctx, gd, gen, time.Now())
	rej, ok := IsRejection(err)
	require.True(t, ok, "%v", err)
	assert.Equal(t, http.StatusBadRequest, rej.Status)
	land(gd, gen, "")

	// Any other service is state, which no tombstone carries, replayed or not.
	for label, services := range map[string]map[string]did.Service{
		"beside another service": {control.DeleteServiceID: {Type: control.DeleteServiceType, Endpoint: "hard"}, "x": {Type: "Other", Endpoint: "y"}},
		"type under another id":  {"delete": {Type: control.DeleteServiceType, Endpoint: "hard"}},
	} {
		t.Run(label, func(t *testing.T) {
			k := newAppKey(t)
			op, d := carGenesis(t, k)
			_, err := v.CheckReplay(ctx, d, tombstone(k, t, land(d, op, ""), services), time.Now())
			rej, ok := IsRejection(err)
			require.True(t, ok, "%v", err)
			assert.Contains(t, rej.Body["error"], did.ErrTombstoneState.Error())
		})
	}

	for label, services := range map[string]map[string]did.Service{
		"endpoint HARD": deleteMarker("HARD"),
		"another type":  {control.DeleteServiceID: {Type: "Other", Endpoint: "hard"}},
	} {
		t.Run(label, func(t *testing.T) {
			k := newAppKey(t)
			op, d := carGenesis(t, k)
			head := land(d, op, "")
			ts := tombstone(k, t, head, services)

			_, err := v.CheckSubmission(ctx, d, ts, time.Now())
			rej, ok := IsRejection(err)
			require.True(t, ok, "%v", err)
			assert.Equal(t, http.StatusBadRequest, rej.Status)

			land(d, ts, head)
			records, err := st.GetLog(ctx, d)
			require.NoError(t, err)
			state := resolveControlState(d, records)
			assert.True(t, state.Deactivated)
			assert.False(t, state.HardDeleted, "a marker submission refuses is never hard")
		})
	}

	t.Run("on a person's tombstone", func(t *testing.T) {
		k := newAppKey(t)
		op, d := k.genesis(t, map[string]did.Service{})
		head := land(d, op, "")
		ts := tombstone(k, t, head, deleteMarker("hard"))
		_, err := v.CheckSubmission(ctx, d, ts, time.Now())
		_, ok := IsRejection(err)
		require.True(t, ok, "%v", err)
		land(d, ts, head)
	})

	t.Run("replay still holds every other check", func(t *testing.T) {
		k := newAppKey(t)
		op, d := carGenesis(t, k)
		head := land(d, op, "")
		ts := tombstone(k, t, head, deleteMarker("hard"))
		ts.EffectiveAt = strPtr(time.Now().UTC().Add(-time.Hour).Format(time.RFC3339)) // after signing
		_, err := v.CheckReplay(ctx, d, ts, time.Now())
		_, ok := IsRejection(err)
		assert.True(t, ok, "%v", err)
	})
}

// The prior-era marker rides on a transfer alone: a car's plc_operation that
// copies it forward, or carries its type under another id, is a 400 naming it.
func TestSubmitPriorEraMarkerRefusedOffTransfer(t *testing.T) {
	f := newFixture(t)
	ck := newAppKey(t)
	carOp, car := carGenesis(t, ck)
	status, body := f.postOp("/"+car, carOp)
	require.Equal(t, http.StatusOK, status, string(body))
	head := cidOf(t, body)

	for label, services := range map[string]map[string]did.Service{
		"copied forward":        {control.PriorEraServiceID: {Type: control.PriorEraServiceType, Endpoint: control.PriorEraErasable}},
		"type under another id": {"x": {Type: control.PriorEraServiceType, Endpoint: control.PriorEraProtected}},
	} {
		t.Run(label, func(t *testing.T) {
			op := ck.sign(t, &did.Operation{
				Type: did.OpTypeCreate, RotationKeys: []string{ck.did}, AlsoKnownAs: []string{},
				Services: services, ControlCommitment: carOp.ControlCommitment, Prev: &head,
			})
			status, body := f.postOp("/"+car, op)
			assert.Equal(t, http.StatusBadRequest, status, string(body))
			assert.Contains(t, string(body), "invalid update operation")
			assert.Contains(t, string(body), control.PriorEraServiceID)
		})
	}
}

// The genesis is checked too (checkCreate): a car created carrying the
// prior-era marker is a 400 naming it, at submission only; a mirror replays
// such a genesis, as it does any marker rule's, and resolution never reads it.
func TestSubmitPriorEraMarkerRefusedOnGenesis(t *testing.T) {
	for label, services := range map[string]map[string]did.Service{
		"the marker":            {control.PriorEraServiceID: {Type: control.PriorEraServiceType, Endpoint: control.PriorEraErasable}},
		"type under another id": {"x": {Type: control.PriorEraServiceType, Endpoint: control.PriorEraProtected}},
	} {
		t.Run(label, func(t *testing.T) {
			f := newFixture(t)
			k := newAppKey(t)
			op := k.sign(t, &did.Operation{
				Type: did.OpTypeCreate, RotationKeys: []string{k.did}, AlsoKnownAs: []string{},
				Services: services, ControlCommitment: strPtr(commitmentFor(t, "did:dimo:owner", 0)),
			})
			d, err := did.DeriveFromGenesis(op)
			require.NoError(t, err)

			status, body := f.postOp("/"+d, op)
			assert.Equal(t, http.StatusBadRequest, status, string(body))
			assert.Contains(t, string(body), "invalid create operation")
			assert.Contains(t, string(body), control.PriorEraServiceID)

			_, err = NewValidator(f.st, did.NetworkProd, 0).CheckReplay(context.Background(), d, op, time.Now())
			require.NoError(t, err, "replay does not run the marker rules")
		})
	}
}
