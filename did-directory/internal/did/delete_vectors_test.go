package did

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"
	"time"

	dimocrypto "github.com/DIMO-Network/node-services/did-directory/internal/crypto"
	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func vectorCases(t *testing.T) map[string]Vector {
	t.Helper()
	f := readVectorFile(t, "../../testdata/vectors/did-ops.json")
	out := map[string]Vector{}
	for _, c := range f.Cases {
		out[c.Name] = c
	}
	return out
}

func vectorOp(v Vector) *Operation {
	u := v.Unsigned
	return &Operation{
		Type: u.Type, RotationKeys: u.RotationKeys, VerificationMethods: u.VerificationMethods,
		AlsoKnownAs: u.AlsoKnownAs, Services: u.Services, ControlCommitment: u.ControlCommitment,
		EffectiveAt: u.EffectiveAt, RevokeSince: u.RevokeSince, Prev: u.Prev, Sig: v.Sig,
	}
}

// The car vectors are operations the directory accepts, each after its prev,
// at its own effectiveAt, signed by the key that prev names, with the marker
// rules of a new submission.
func TestCarDeleteVectorsPassValidation(t *testing.T) {
	cases := vectorCases(t)
	genesis := vectorOp(cases["car-genesis-k1-custody"])
	require.NoError(t, ValidateCreate(genesis))
	genesisState := ResolveControlState(cases["car-genesis-k1-custody"].DID, []Operation{*genesis})

	transfer := vectorOp(cases["car-transfer"])
	rotation := vectorOp(cases["car-revoke-since"])
	steps := []struct {
		name  string
		head  *Operation
		state *control.State
		mode  string
	}{
		{"car-tombstone-plain", genesis, genesisState, ""},
		{"car-tombstone-soft", genesis, genesisState, control.DeleteModeSoft},
		{"car-tombstone-hard", genesis, genesisState, control.DeleteModeHard},
		{"car-transfer", genesis, genesisState, ""},
		{"car-transfer-tombstone-hard", transfer, ResolveControlState("car", []Operation{*genesis, *transfer}), control.DeleteModeHard},
		{"car-revoke-since", genesis, genesisState, ""},
		{"car-revoke-since-tombstone-hard", rotation, ResolveControlState("car", []Operation{*genesis, *rotation}), control.DeleteModeHard},
	}
	for _, s := range steps {
		t.Run(s.name, func(t *testing.T) {
			v, ok := cases[s.name]
			require.True(t, ok)
			op := vectorOp(v)
			headCID, err := ComputeCID(s.head)
			require.NoError(t, err)
			require.NotNil(t, op.Prev)
			assert.Equal(t, headCID, *op.Prev, "prev is the head")
			require.NotNil(t, op.EffectiveAt, "every car vector carries effectiveAt")
			at, err := time.Parse(time.RFC3339, *op.EffectiveAt)
			require.NoError(t, err)

			require.NoError(t, ValidateUpdate(op))
			require.NoError(t, ValidateDeleteMarker(op, s.head))
			require.NoError(t, ValidateTransition(s.head, s.state, op, at))
			require.NoError(t, VerifyOperationSignature(op, s.head.RotationKeys), "signed by the head's custody key")
			assert.Equal(t, s.head.RotationKeys[0], v.SignerDIDKey)

			if s.mode == "" {
				assert.Empty(t, op.Services)
			} else {
				assert.Equal(t, map[string]Service{control.DeleteServiceID: {Type: control.DeleteServiceType, Endpoint: s.mode}}, op.Services)
			}
		})
	}

	// The transfer commits the buyer (genesis-wallet-r1-signing) to era 1 and
	// hands the car to the buyer's custody key.
	require.NotNil(t, transfer.ControlCommitment)
	require.NoError(t, control.Verify(*transfer.ControlCommitment, control.Opening{
		Controller: cases["genesis-wallet-r1-signing"].DID, Era: 1, Salt: VectorCarTransferSalt,
	}))
	assert.NotEqual(t, genesis.RotationKeys, transfer.RotationKeys)
	salt, err := base64.RawURLEncoding.DecodeString(VectorCarTransferSalt)
	require.NoError(t, err)
	for i, b := range salt {
		assert.Equal(t, byte(0x20+i), b)
	}
	_, err = dimocrypto.DecodeDIDKey(transfer.RotationKeys[0])
	require.NoError(t, err)

	// The revoke_since re-commits the same owner (genesis-wallet-only) to era
	// 1, rotates custody to a new key, and records a compromise window that
	// ends at its effectiveAt.
	require.NotNil(t, rotation.ControlCommitment)
	require.NoError(t, control.Verify(*rotation.ControlCommitment, control.Opening{
		Controller: cases["genesis-wallet-only"].DID, Era: 1, Salt: VectorCarRevokeSinceSalt,
	}))
	assert.NotEqual(t, genesis.RotationKeys, rotation.RotationKeys)
	assert.NotEqual(t, transfer.RotationKeys, rotation.RotationKeys)
	require.NotNil(t, rotation.RevokeSince)
	assert.Equal(t, "2026-09-01T00:00:00Z", *rotation.RevokeSince)
	assert.Equal(t, "2026-09-02T00:00:00Z", *rotation.EffectiveAt)
	salt, err = base64.RawURLEncoding.DecodeString(VectorCarRevokeSinceSalt)
	require.NoError(t, err)
	for i, b := range salt {
		assert.Equal(t, byte(0x40+i), b)
	}
}

func TestControlStateVectorsUpToDate(t *testing.T) {
	got, err := GenerateControlStateVectors()
	require.NoError(t, err)
	raw, err := os.ReadFile("../../testdata/vectors/control-state.json")
	require.NoError(t, err)
	var want ControlStateVectorFile
	require.NoError(t, json.Unmarshal(raw, &want))
	assert.Equal(t, want, got)
}

// Each control-state case is the resolution of the did-ops.json cases it
// names, and the four are the ones the SDK and dq need: soft and hard on a
// car that never changed hands, hard after a sale, where only the buyer's
// era is deleted, and hard after the owner's own revoke_since, where only the
// era since the rotation is.
func TestControlStateVectorsResolve(t *testing.T) {
	cases := vectorCases(t)
	raw, err := os.ReadFile("../../testdata/vectors/control-state.json")
	require.NoError(t, err)
	var f ControlStateVectorFile
	require.NoError(t, json.Unmarshal(raw, &f))

	byName := map[string]ControlStateVector{}
	for _, c := range f.Cases {
		var ops []Operation
		for _, name := range c.Ops {
			v, ok := cases[name]
			require.True(t, ok, "%s names %s", c.Name, name)
			ops = append(ops, *vectorOp(v))
		}
		assert.Equal(t, cases["car-genesis-k1-custody"].DID, c.DID, c.Name)
		assert.Equal(t, ResolveControlState(c.DID, ops), &c.State, c.Name)
		byName[c.Name] = c
	}
	require.Len(t, byName, 4)

	soft := byName["genesis-soft"].State
	assert.True(t, soft.Deactivated)
	assert.False(t, soft.HardDeleted)

	hard := byName["genesis-hard"].State
	assert.True(t, hard.HardDeleted)
	assert.Nil(t, hard.HardDeletedFrom, "the genesis era has no start")

	sold := byName["genesis-transfer-hard"].State
	assert.True(t, sold.HardDeleted)
	require.Len(t, sold.Eras, 2)
	require.NotNil(t, sold.HardDeletedFrom)
	assert.Equal(t, *sold.Eras[1].Start, *sold.HardDeletedFrom)
	assert.Equal(t, *sold.Eras[0].End, *sold.HardDeletedFrom, "the seller's era ends where the deleted one starts")

	rotated := byName["genesis-revokesince-hard"].State
	assert.True(t, rotated.HardDeleted)
	require.Len(t, rotated.Eras, 2)
	require.NotNil(t, rotated.HardDeletedFrom)
	rotatedAt := time.Date(2026, 9, 2, 0, 0, 0, 0, time.UTC)
	assert.Equal(t, rotatedAt, *rotated.HardDeletedFrom, "the rotation, the revoke_since's effectiveAt")
	assert.Equal(t, rotatedAt, *rotated.Eras[1].Start)
	window := []control.Revocation{{From: time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC), To: rotatedAt}}
	assert.Equal(t, window, rotated.Eras[0].Revocations)
	assert.Equal(t, window, rotated.Eras[1].Revocations, "the window travels into the deleted era")
}
