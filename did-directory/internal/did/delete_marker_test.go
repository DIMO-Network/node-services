package did

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func deleteMarker(mode string) map[string]Service {
	return map[string]Service{control.DeleteServiceID: {Type: control.DeleteServiceType, Endpoint: mode}}
}

func tombstoneAt(at time.Time, services map[string]Service) Operation {
	return Operation{Type: OpTypeTombstone, Services: services, EffectiveAt: ptr(at.Format(time.RFC3339)), Prev: ptr("cid")}
}

// A hard marker on a car's tombstone resolves to HardDeleted. The walk starts
// at the final era: a car that never changed hands reaches the genesis era,
// which is open at the front, so it has no HardDeletedFrom. After a sale with
// no marker, which reads as protected, the walk stops at the buyer's era, so
// HardDeletedFrom is the sale. (The walk across revoke-since and erasable
// sales is TestResolveControlState_HardDeleteWalk's.)
func TestResolveHardTombstone(t *testing.T) {
	genesis := controlledGenesis(t)
	at := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	hard := tombstoneAt(at, deleteMarker(control.DeleteModeHard))

	st := ResolveControlState("did:dimo:car", []Operation{*genesis, hard})
	assert.True(t, st.Deactivated)
	assert.True(t, st.HardDeleted)
	assert.Nil(t, st.HardDeletedFrom, "the genesis era has no start")
	require.Len(t, st.Eras, 1)
	assert.Equal(t, at, *st.Eras[0].End)
	raw, err := json.Marshal(st)
	require.NoError(t, err)
	assert.Contains(t, string(raw), `"deactivated":true,"hardDeleted":true}`)
	assert.NotContains(t, string(raw), "hardDeletedFrom")

	sold := at.Add(-30 * 24 * time.Hour)
	transfer := Operation{
		Type: OpTypeTransfer, ControlCommitment: ptr(testCommitment(t, "did:dimo:buyer", 1)),
		EffectiveAt: ptr(sold.Format(time.RFC3339)), Prev: ptr("cid"),
	}
	st = ResolveControlState("did:dimo:car", []Operation{*genesis, transfer, hard})
	assert.True(t, st.HardDeleted)
	require.NotNil(t, st.HardDeletedFrom)
	assert.Equal(t, sold, *st.HardDeletedFrom, "the protected sale stops the walk: the buyer's era's start, not the car's")
	require.Len(t, st.Eras, 2)
	assert.Equal(t, sold, *st.Eras[0].End)
	assert.Equal(t, at, *st.Eras[1].End)
	raw, err = json.Marshal(st)
	require.NoError(t, err)
	assert.Contains(t, string(raw), `"deactivated":true,"hardDeleted":true,"hardDeletedFrom":"2026-11-08T12:00:00Z"}`)

	var back control.State
	require.NoError(t, json.Unmarshal(raw, &back))
	assert.Equal(t, st, &back, "the JSON round-trips")

	// Soft, and a tombstone with no marker, deactivate and are not hard.
	for label, services := range map[string]map[string]Service{
		"no services":   nil,
		"empty":         {},
		"soft":          deleteMarker(control.DeleteModeSoft),
		"other service": {"x": {Type: "Other", Endpoint: "y"}},
	} {
		st := ResolveControlState("did:dimo:car", []Operation{*genesis, transfer, tombstoneAt(at, services)})
		assert.True(t, st.Deactivated, label)
		assert.False(t, st.HardDeleted, label)
		assert.Nil(t, st.HardDeletedFrom, label)
		assert.Equal(t, at, *st.Eras[1].End, label)
		raw, err := json.Marshal(st)
		require.NoError(t, err)
		assert.NotContains(t, string(raw), "hardDeleted", label)
	}
}

// Resolution reads hard only from the exact marker, alone on a controlled
// DID's tombstone. ValidateUpdate lets no other marker into a log, but
// resolution reads whatever rows the store holds without validating them again,
// so it does not rely on that: a malformed marker is a plain tombstone and
// never erases anything.
func TestResolveMarkerExactAndCarOnly(t *testing.T) {
	genesis := controlledGenesis(t)
	at := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	marker := func(id, typ, endpoint string) map[string]Service {
		return map[string]Service{id: {Type: typ, Endpoint: endpoint}}
	}
	for label, services := range map[string]map[string]Service{
		"upper-case endpoint":  marker(control.DeleteServiceID, control.DeleteServiceType, "HARD"),
		"capitalized endpoint": marker(control.DeleteServiceID, control.DeleteServiceType, "Hard"),
		"leading space":        marker(control.DeleteServiceID, control.DeleteServiceType, " hard"),
		"trailing space":       marker(control.DeleteServiceID, control.DeleteServiceType, "hard "),
		"empty endpoint":       marker(control.DeleteServiceID, control.DeleteServiceType, ""),
		"other type":           marker(control.DeleteServiceID, "DimoDelete", control.DeleteModeHard),
		"type in lower case":   marker(control.DeleteServiceID, "dimodeletemode", control.DeleteModeHard),
		"other id":             marker("dimo_delete_1", control.DeleteServiceType, control.DeleteModeHard),
		"id with a #":          marker("#"+control.DeleteServiceID, control.DeleteServiceType, control.DeleteModeHard),
		"beside another service": {
			control.DeleteServiceID: {Type: control.DeleteServiceType, Endpoint: control.DeleteModeHard},
			"dimo_org_host":         {Type: "DimoOrgHost", Endpoint: "https://h.example"},
		},
	} {
		st := ResolveControlState("did:dimo:car", []Operation{*genesis, tombstoneAt(at, services)})
		assert.True(t, st.Deactivated, label)
		assert.False(t, st.HardDeleted, label)
		assert.Nil(t, st.HardDeletedFrom, label)
	}

	// The exact marker on a DID with no control commitment (a person) is no
	// car's deletion.
	_, k := generateTestKey(t)
	person := Operation{Type: OpTypeCreate, RotationKeys: []string{k}, VerificationMethods: map[string]string{"signing": k}, AlsoKnownAs: []string{}, Services: map[string]Service{}}
	st := ResolveControlState("did:dimo:person", []Operation{person, tombstoneAt(at, deleteMarker(control.DeleteModeHard))})
	assert.True(t, st.Deactivated)
	assert.False(t, st.HardDeleted, "car only")
	assert.Empty(t, st.Eras)
}

func TestValidateDeleteMarker(t *testing.T) {
	car := controlledGenesis(t)
	_, k := generateTestKey(t)
	person := &Operation{Type: OpTypeCreate, RotationKeys: []string{k}, VerificationMethods: map[string]string{"signing": k}, AlsoKnownAs: []string{}, Services: map[string]Service{}}
	at := time.Now().UTC()

	for _, mode := range []string{control.DeleteModeSoft, control.DeleteModeHard} {
		op := tombstoneAt(at, deleteMarker(mode))
		assert.NoError(t, ValidateDeleteMarker(&op, car), mode)
	}
	plain := tombstoneAt(at, nil)
	assert.NoError(t, ValidateDeleteMarker(&plain, car), "no marker means soft")
	assert.NoError(t, ValidateDeleteMarker(&plain, person))
	other := tombstoneAt(at, map[string]Service{"x": {Type: "Other", Endpoint: "y"}})
	assert.NoError(t, ValidateDeleteMarker(&other, person), "a tombstone's other services are not the marker's business")
	assert.NoError(t, ValidateDeleteMarker(person, nil))

	bad := map[string]struct {
		op   Operation
		head *Operation
	}{
		"on a person's tombstone": {tombstoneAt(at, deleteMarker(control.DeleteModeHard)), person},
		"endpoint HARD":           {tombstoneAt(at, deleteMarker("HARD")), car},
		"endpoint erase":          {tombstoneAt(at, deleteMarker("erase")), car},
		"empty endpoint":          {tombstoneAt(at, deleteMarker("")), car},
		"other type":              {tombstoneAt(at, map[string]Service{control.DeleteServiceID: {Type: "Other", Endpoint: "hard"}}), car},
		"type under another id":   {tombstoneAt(at, map[string]Service{"delete": {Type: control.DeleteServiceType, Endpoint: "hard"}}), car},
		"beside another service": {tombstoneAt(at, map[string]Service{
			control.DeleteServiceID: {Type: control.DeleteServiceType, Endpoint: "hard"},
			"x":                     {Type: "Other", Endpoint: "y"},
		}), car},
		"two markers": {tombstoneAt(at, map[string]Service{
			control.DeleteServiceID: {Type: control.DeleteServiceType, Endpoint: "hard"},
			"y":                     {Type: control.DeleteServiceType, Endpoint: "soft"},
		}), car},
		"the id on a person's update": {Operation{Type: OpTypeCreate, Services: deleteMarker("hard"), Prev: ptr("cid")}, person},
		"the type on a person's update": {Operation{Type: OpTypeCreate, Services: map[string]Service{
			"x": {Type: control.DeleteServiceType, Endpoint: "soft"},
		}, Prev: ptr("cid")}, person},
		"on a genesis":         {Operation{Type: OpTypeCreate, Services: deleteMarker("hard")}, nil},
		"on a car's update":    {Operation{Type: OpTypeCreate, Services: deleteMarker("hard"), Prev: ptr("cid")}, car},
		"on a transfer":        {Operation{Type: OpTypeTransfer, Services: deleteMarker("hard"), Prev: ptr("cid")}, car},
		"on a revoke_since":    {Operation{Type: OpTypeRevokeSince, Services: deleteMarker("soft"), Prev: ptr("cid")}, car},
		"tombstone, no head":   {tombstoneAt(at, deleteMarker("hard")), nil},
		"another type, no id":  {tombstoneAt(at, map[string]Service{"z": {Type: control.DeleteServiceType, Endpoint: "soft"}}), car},
		"id, type of another":  {tombstoneAt(at, map[string]Service{control.DeleteServiceID: {Type: "DimoApp", Endpoint: "soft"}}), car},
		"endpoint with spaces": {tombstoneAt(at, deleteMarker(" soft ")), car},
	}
	for label, c := range bad {
		t.Run(label, func(t *testing.T) {
			assert.Error(t, ValidateDeleteMarker(&c.op, c.head))
		})
	}
}
