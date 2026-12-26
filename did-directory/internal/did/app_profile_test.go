package did

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func appServices() map[string]Service {
	return map[string]Service{
		"dimo_app":        {Type: "DimoApp", Endpoint: "Fleet Example"},
		"dimo_redirect_1": {Type: "DimoRedirectUri", Endpoint: "https://fleet.example/cb"},
		"dimo_redirect_2": {Type: "DimoRedirectUri", Endpoint: "http://localhost:8787/cb"},
	}
}

func appGenesis(t *testing.T, services map[string]Service) *Operation {
	t.Helper()
	key, didKey := generateTestKey(t)
	op := &Operation{
		Type: OpTypeCreate, RotationKeys: []string{didKey},
		VerificationMethods: map[string]string{"signing": didKey},
		AlsoKnownAs:         []string{}, Services: services,
	}
	sign(t, key, op)
	return op
}

// acceptCreate and acceptUpdate are what the directory runs on a new
// operation: the checks stored history is also held to, then the app profile
// rules, which apply only to a new operation.
func acceptCreate(op *Operation) error {
	if err := ValidateCreate(op, NetworkProd); err != nil {
		return err
	}
	return ValidateAppProfile(op)
}

func acceptUpdate(op *Operation) error {
	if err := ValidateUpdate(op); err != nil {
		return err
	}
	return ValidateAppProfile(op)
}

func TestAppProfile_CreateAccepted(t *testing.T) {
	op := appGenesis(t, appServices())
	require.NoError(t, acceptCreate(op))

	d, err := DeriveFromGenesis(op)
	require.NoError(t, err)
	doc, err := GenerateDocument(d, op, ResolveControlState(d, []Operation{*op}))
	require.NoError(t, err)
	var got []ServiceEntry
	got = append(got, doc.Service...)
	assert.Contains(t, got, ServiceEntry{ID: "#dimo_app", Type: "DimoApp", ServiceEndpoint: "Fleet Example"})
	assert.Contains(t, got, ServiceEntry{ID: "#dimo_redirect_2", Type: "DimoRedirectUri", ServiceEndpoint: "http://localhost:8787/cb"})
}

func TestAppProfile_CreateRefusals(t *testing.T) {
	with := func(mut func(map[string]Service)) map[string]Service {
		s := appServices()
		mut(s)
		return s
	}
	cases := map[string]map[string]Service{
		"redirect with no dimo_app": with(func(s map[string]Service) { delete(s, "dimo_app") }),
		"duplicate endpoint": with(func(s map[string]Service) {
			s["dimo_redirect_2"] = Service{Type: "DimoRedirectUri", Endpoint: "https://fleet.example/cb"}
		}),
		"bidi override in the name": with(func(s map[string]Service) {
			s["dimo_app"] = Service{Type: "DimoApp", Endpoint: "Fleet\u202eExample"}
		}),
		"zero-width space in the name": with(func(s map[string]Service) {
			s["dimo_app"] = Service{Type: "DimoApp", Endpoint: "Fleet\u200bExample"}
		}),
		"http on example.com": with(func(s map[string]Service) {
			s["dimo_redirect_1"] = Service{Type: "DimoRedirectUri", Endpoint: "http://example.com/cb"}
		}),
		"fragment": with(func(s map[string]Service) {
			s["dimo_redirect_1"] = Service{Type: "DimoRedirectUri", Endpoint: "https://fleet.example/cb#frag"}
		}),
		"userinfo": with(func(s map[string]Service) {
			s["dimo_redirect_1"] = Service{Type: "DimoRedirectUri", Endpoint: "https://u:p@fleet.example/cb"}
		}),
		"dimo_app with the wrong type": with(func(s map[string]Service) {
			s["dimo_app"] = Service{Type: "Other", Endpoint: "Fleet"}
		}),
	}
	for label, services := range cases {
		t.Run(label, func(t *testing.T) {
			op := appGenesis(t, services)
			assert.Error(t, acceptCreate(op))
			// Stored history is not held to the profile rules: an operation
			// accepted before they existed still replays.
			assert.NoError(t, ValidateCreate(op, NetworkProd))
		})
	}
}

func TestAppProfile_ElevenRedirects(t *testing.T) {
	services := map[string]Service{"dimo_app": {Type: "DimoApp", Endpoint: "Fleet"}}
	ids := []string{"dimo_redirect_1", "dimo_redirect_2", "dimo_redirect_3", "dimo_redirect_4", "dimo_redirect_5",
		"dimo_redirect_6", "dimo_redirect_7", "dimo_redirect_8", "dimo_redirect_9", "dimo_redirect_10"}
	for i, id := range ids {
		services[id] = Service{Type: "DimoRedirectUri", Endpoint: "https://fleet.example/" + string(rune('a'+i))}
	}
	require.NoError(t, acceptCreate(appGenesis(t, services)), "ten is the cap")

	services["dimo_redirect_11"] = Service{Type: "DimoRedirectUri", Endpoint: "https://fleet.example/k"}
	err := acceptCreate(appGenesis(t, services))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "dimo_redirect_11")
}

func TestAppProfile_PlcUpdate(t *testing.T) {
	op := updateOfType(t, OpTypeCreate)
	_, didKey := generateTestKey(t)
	op.RotationKeys = []string{didKey}
	op.VerificationMethods = map[string]string{"signing": didKey}
	op.Services = appServices()
	require.NoError(t, acceptUpdate(op))

	op.Services["dimo_redirect_1"] = Service{Type: "DimoRedirectUri", Endpoint: "http://example.com/cb"}
	assert.Error(t, acceptUpdate(op))
	assert.NoError(t, ValidateUpdate(op), "not a rule for stored history")
}

// An app profile on a controlled DID (a car) is refused in a create, in a
// plc update and in a transfer, and a revoke_since or a move cannot smuggle
// one in.
func TestAppProfile_RefusedOnControlledDID(t *testing.T) {
	car := controlledGenesis(t)
	car.Services = appServices()
	err := acceptCreate(car)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "controlled")

	car.Services = map[string]Service{"dimo_app": {Type: "DimoApp", Endpoint: "Fleet"}}
	assert.Error(t, acceptCreate(car), "a name alone is refused too")

	// A plc update of a car.
	upd := updateOfType(t, OpTypeCreate)
	_, didKey := generateTestKey(t)
	upd.RotationKeys = []string{didKey}
	upd.ControlCommitment = ptr(testCommitment(t, "did:dimo:avis", 0))
	upd.Services = appServices()
	assert.Error(t, acceptUpdate(upd))
	upd.Services = map[string]Service{}
	assert.NoError(t, acceptUpdate(upd), "the same update with no app services is fine")

	// A transfer, a revoke_since and a move.
	for _, typ := range []string{OpTypeTransfer, OpTypeRevokeSince, OpTypeMove} {
		op := updateOfType(t, typ)
		op.RotationKeys = []string{didKey}
		op.Services = appServices()
		assert.Error(t, acceptUpdate(op), typ)
		op.Services = map[string]Service{}
		assert.NoError(t, acceptUpdate(op), typ)
	}
}

func TestAppProfile_OtherServicesAreNotChecked(t *testing.T) {
	op := appGenesis(t, map[string]Service{
		"storage":       {Type: "DimoStorageNode", Endpoint: "https://node7.dimo.zone"},
		"dimo_org_host": {Type: "DimoOrgHost", Endpoint: "https://orghost.dimo.zone"},
	})
	assert.NoError(t, acceptCreate(op))
}

// A tombstone carries no state, so it has no profile to check.
func TestAppProfile_TombstoneHasNoProfile(t *testing.T) {
	op := updateOfType(t, OpTypeTombstone)
	op.Services = map[string]Service{"dimo_app": {Type: "Other", Endpoint: ""}}
	assert.NoError(t, ValidateAppProfile(op))
}
