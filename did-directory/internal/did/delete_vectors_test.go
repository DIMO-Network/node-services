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
// names, and they are the ones the SDK and dq need: soft and hard on a car
// that never changed hands; hard after a sale, where only the buyer's era is
// deleted unless the seller consented; hard after the owner's own
// revoke_since, where the era before the rotation is deleted too; and the
// chains that mix them.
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
	require.Len(t, byName, 17)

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
	assert.Nil(t, rotated.HardDeletedFrom, "the owner's era before the rotation is deleted too: the whole history")
	rotatedAt := time.Date(2026, 9, 2, 0, 0, 0, 0, time.UTC)
	assert.Equal(t, rotatedAt, *rotated.Eras[1].Start)
	window := []control.Revocation{{From: time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC), To: rotatedAt}}
	assert.Equal(t, window, rotated.Eras[0].Revocations)
	assert.Equal(t, window, rotated.Eras[1].Revocations, "the window travels into the deleted era")

	// Each case's era count and where the deleted history starts: the start
	// of the era named, 0 for the genesis era, whose start is nil (the whole
	// history), and -1 for no hard delete.
	soldAt := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	resoldAt := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	for name, want := range map[string]struct {
		eras, from int
		start      time.Time
	}{
		"genesis-soft":                                               {1, -1, time.Time{}},
		"genesis-hard":                                               {1, 0, time.Time{}},
		"genesis-transfer-hard":                                      {2, 1, soldAt},
		"genesis-revokesince-hard":                                   {2, 0, time.Time{}},
		"genesis-transfer-protected-hard":                            {2, 1, soldAt},
		"genesis-transfer-erasable-hard":                             {2, 0, time.Time{}},
		"genesis-transfer-erasable-soft":                             {2, -1, time.Time{}},
		"genesis-transfer-resale-erasable-hard":                      {3, 1, soldAt},
		"genesis-transfer-erasable-resale-protected-hard":            {3, 2, resoldAt},
		"genesis-transfer-revokesince-hard":                          {3, 1, soldAt},
		"genesis-transfer-erasable-revokesince-resale-erasable-hard": {4, 0, time.Time{}},
		"genesis-transfer-marker-wrong-type-hard":                    {2, 1, soldAt},
		"genesis-transfer-marker-not-alone-hard":                     {2, 1, soldAt},
		"genesis-transfer-marker-capitalized-hard":                   {2, 1, soldAt},
		"genesis-move-hard":                                          {1, 0, time.Time{}},
		"genesis-transfer-move-hard":                                 {2, 1, soldAt},
		"genesis-transfer-erasable-move-hard":                        {2, 0, time.Time{}},
	} {
		c, ok := byName[name]
		require.True(t, ok, name)
		st := c.State
		assert.True(t, st.Deactivated, name)
		require.Len(t, st.Eras, want.eras, name)
		switch {
		case want.from < 0:
			assert.False(t, st.HardDeleted, name)
			assert.Nil(t, st.HardDeletedFrom, name)
		case want.from == 0:
			assert.True(t, st.HardDeleted, name)
			assert.Nil(t, st.HardDeletedFrom, name)
		default:
			assert.True(t, st.HardDeleted, name)
			require.NotNil(t, st.HardDeletedFrom, name)
			assert.Equal(t, want.start, *st.HardDeletedFrom, name)
			assert.Equal(t, *st.Eras[want.from].Start, *st.HardDeletedFrom, name)
		}
		for n := range st.Eras {
			assert.Equal(t, want.from >= 0 && n >= want.from, st.EraHardDeleted(uint64(n)), "%s era %d", name, n)
		}
	}

	// A move replaces the commitment of the era it moves and nothing else:
	// the era keeps its number and start, and the state is the one the same
	// log without the move resolves to, with the moved commitment.
	for name, c := range map[string]struct {
		move, without string
	}{
		"genesis-move-hard":                   {"car-move", "genesis-hard"},
		"genesis-transfer-move-hard":          {"car-transfer-move", "genesis-transfer-hard"},
		"genesis-transfer-erasable-move-hard": {"car-transfer-erasable-move", "genesis-transfer-erasable-hard"},
	} {
		moved := byName[name].State
		want := byName[c.without].State
		require.Len(t, want.Eras, len(moved.Eras), name)
		last := len(want.Eras) - 1
		want.Eras = append([]control.Era(nil), want.Eras...)
		want.Eras[last].Commitment = *vectorOp(cases[c.move]).ControlCommitment
		// The deletes share effectiveAt, so the final era ends at the same time.
		assert.Equal(t, want, moved, name)
	}
}

// Every control-state log is a chain the directory would store: the genesis
// derives the DID, each operation's prev is the CID of the one before it and
// is signed by that one's custody key, and each is a legal successor of it at
// its own effectiveAt; the prior-era marker rules run on each.
func TestControlStateVectorsAreSignedChains(t *testing.T) {
	cases := vectorCases(t)
	raw, err := os.ReadFile("../../testdata/vectors/control-state.json")
	require.NoError(t, err)
	var f ControlStateVectorFile
	require.NoError(t, json.Unmarshal(raw, &f))
	// The malformed prior-era markers stay valid replay vectors (resolution
	// reads them as protected) but submission refuses them.
	malformed := map[string]bool{
		"car-transfer-marker-wrong-type":  true,
		"car-transfer-marker-not-alone":   true,
		"car-transfer-marker-capitalized": true,
	}

	for _, c := range f.Cases {
		t.Run(c.Name, func(t *testing.T) {
			require.NotEmpty(t, c.Ops)
			genesis := vectorOp(cases[c.Ops[0]])
			require.NoError(t, ValidateCreate(genesis))
			d, err := DeriveFromGenesis(genesis)
			require.NoError(t, err)
			assert.Equal(t, c.DID, d)

			log := []Operation{*genesis}
			for _, name := range c.Ops[1:] {
				v, ok := cases[name]
				require.True(t, ok, name)
				op, head := vectorOp(v), &log[len(log)-1]
				headCID, err := ComputeCID(head)
				require.NoError(t, err)
				require.NotNil(t, op.Prev, name)
				assert.Equal(t, headCID, *op.Prev, "%s: prev is the head", name)
				require.NoError(t, VerifyOperationSignature(op, head.RotationKeys), "%s: signed by the head's custody key", name)
				assert.Equal(t, head.RotationKeys[0], v.SignerDIDKey, name)
				require.NotNil(t, op.EffectiveAt, "%s: every car vector carries effectiveAt", name)
				at, err := time.Parse(time.RFC3339, *op.EffectiveAt)
				require.NoError(t, err, name)
				require.NoError(t, ValidateUpdate(op), name)
				require.NoError(t, ValidateDeleteMarker(op, head), name)
				if malformed[name] {
					require.Error(t, ValidateTransferMarker(op, head), "%s: submission refuses it", name)
				} else {
					require.NoError(t, ValidateTransferMarker(op, head), name)
				}
				require.NoError(t, ValidateTransition(head, ResolveControlState(c.DID, log), op, at), name)
				require.NoError(t, ValidateMoveCommitment(log, op), name)
				log = append(log, *op)
			}
		})
	}

	// The new commitments open with the fixed salts.
	for _, o := range []struct {
		op, controller string
		era            uint64
		salt           string
		first          byte
	}{
		{"car-transfer-erasable", "genesis-wallet-r1-signing", 1, VectorCarTransferSalt, 0x20},
		{"car-transfer-resale-erasable", "genesis-wallet-k1-signing-alias", 2, VectorCarResaleSalt, 0x60},
		{"car-transfer-erasable-resale-protected", "genesis-wallet-k1-signing-alias", 2, VectorCarResaleSalt, 0x60},
		{"car-transfer-erasable-revoke-since-resale-erasable", "genesis-wallet-k1-signing-alias", 3, VectorCarResaleSalt, 0x60},
		{"car-transfer-revoke-since", "genesis-wallet-r1-signing", 2, VectorCarBuyerRevokeSinceSalt, 0x80},
		{"car-transfer-erasable-revoke-since", "genesis-wallet-r1-signing", 2, VectorCarBuyerRevokeSinceSalt, 0x80},
		{"car-move", "genesis-wallet-k1-signing-alias", 0, VectorCarMoveSalt, 0xa0},
		{"car-transfer-move", "genesis-wallet-k1-signing-alias", 1, VectorCarMoveSalt, 0xa0},
		{"car-transfer-erasable-move", "genesis-wallet-k1-signing-alias", 1, VectorCarMoveSalt, 0xa0},
	} {
		op := vectorOp(cases[o.op])
		require.NotNil(t, op.ControlCommitment, o.op)
		require.NoError(t, control.Verify(*op.ControlCommitment, control.Opening{
			Controller: cases[o.controller].DID, Era: o.era, Salt: o.salt,
		}), o.op)
		salt, err := base64.RawURLEncoding.DecodeString(o.salt)
		require.NoError(t, err)
		for i, b := range salt {
			assert.Equal(t, o.first+byte(i), b, o.op)
		}
	}
}

// car-move-back-to-genesis-commitment is a move the directory refuses: after
// car-move, the key it handed custody to moves the car back to the genesis
// commitment, which is public in the log and opened by the owner's genesis
// opening. Every rule that sees only the era and the head passes it; the
// whole log refuses it (ValidateMoveCommitment). It is a did-ops vector only:
// control-state cases are chains the directory stores.
func TestMoveBackVectorIsRefused(t *testing.T) {
	cases := vectorCases(t)
	genesis := vectorOp(cases["car-genesis-k1-custody"])
	moved := vectorOp(cases["car-move"])
	v, ok := cases["car-move-back-to-genesis-commitment"]
	require.True(t, ok)
	op := vectorOp(v)

	movedCID, err := ComputeCID(moved)
	require.NoError(t, err)
	require.NotNil(t, op.Prev)
	assert.Equal(t, movedCID, *op.Prev, "prev is car-move")
	require.NoError(t, VerifyOperationSignature(op, moved.RotationKeys), "signed by the key car-move handed custody to")
	assert.Equal(t, OpTypeMove, op.Type)
	require.NotNil(t, op.ControlCommitment)
	assert.Equal(t, *genesis.ControlCommitment, *op.ControlCommitment, "the genesis commitment, byte for byte")
	require.NoError(t, control.Verify(*op.ControlCommitment, control.Opening{
		Controller: cases["genesis-wallet-only"].DID, Era: 0, Salt: VectorCarSalt,
	}), "the owner's genesis opening opens it")

	at, err := time.Parse(time.RFC3339, *op.EffectiveAt)
	require.NoError(t, err)
	log := []Operation{*genesis, *moved}
	require.NoError(t, ValidateUpdate(op))
	require.NoError(t, ValidateDeleteMarker(op, moved))
	require.NoError(t, ValidateTransferMarker(op, moved))
	require.NoError(t, ValidateTransition(moved, ResolveControlState(v.DID, log), op, at),
		"the era and the head alone do not refuse it")
	err = ValidateMoveCommitment(log, op)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "already held")
}
