package main

import (
	"bytes"
	"context"
	"os"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// P1/S3: a move re-commits the current era to the new account. dimocli takes
// the new account's custody key, its commitment for the current era and its
// acceptance v2 of kind move, signs dimo_move with the head's custody key,
// and writes no opening: the new account holds its own. The head here is an
// erasable sale, whose marker the move must not carry.
func TestMove_ResolvesSameEra(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	cur, err := newFileSignerNew()
	require.NoError(t, err)
	require.NoError(t, SaveKey(carDID, cur.key))
	second, err := newFileSignerNew()
	require.NoError(t, err)
	head, era := erasableHead(t, cur.DIDKey()) // era 3, started an hour ago
	_, commitment, err := newCommitment("did:dimo:second", 3, false)
	require.NoError(t, err)
	_, other, err := newCommitment("did:dimo:second", 3, false)
	require.NoError(t, err)
	v2 := func(era uint64, kind, commitment string) string {
		proof, err := second.SignDomain(context.Background(), didkey.DomainCustody, custodyAcceptanceV2(carDID, "did:dimo:second", era, kind, commitment))
		require.NoError(t, err)
		return proof
	}
	move := func(proof, commitment string) moveArgs {
		return moveArgs{Car: carDID, To: "did:dimo:second", NewKey: second.DIDKey(), Proof: proof, Commitment: commitment}
	}

	c, ops := carDirectoryAt(t, head, era)
	var out bytes.Buffer
	require.NoError(t, executeMove(context.Background(), c, &turnkeyFlags{}, move(v2(3, custodyKindMove, commitment), commitment), &out))
	require.Len(t, *ops, 1)
	op := (*ops)[0]
	assert.Equal(t, did.OpTypeMove, op.Type)
	assert.Equal(t, []string{second.DIDKey()}, op.RotationKeys)
	assert.Equal(t, commitment, *op.ControlCommitment)
	assert.Equal(t, map[string]did.Service{}, op.Services, "the head's prior-era marker stays on the sale")
	assert.Nil(t, op.RevokeSince)
	at, err := time.Parse(time.RFC3339, *op.EffectiveAt)
	require.NoError(t, err)
	assert.WithinDuration(t, time.Now(), at, 2*time.Second)
	directoryAccepts(t, head, era, op)
	assert.Contains(t, out.String(), "Era: 3")

	// The era stays: resolution replaces its commitment and nothing else.
	_, genesisCommitment, err := newCommitment("did:dimo:fleet", 0, false)
	require.NoError(t, err)
	genesis := did.Operation{Type: did.OpTypeCreate, RotationKeys: head.RotationKeys, ControlCommitment: &genesisCommitment}
	before := did.ResolveControlState(carDID, []did.Operation{genesis, head})
	after := did.ResolveControlState(carDID, []did.Operation{genesis, head, *op})
	require.Len(t, after.Eras, len(before.Eras), "a move opens no era")
	want := *before.Current()
	want.Commitment = commitment
	assert.Equal(t, want, *after.Current())

	_, err = LoadOpening(carDID)
	assert.ErrorIs(t, err, os.ErrNotExist, "dimocli writes no opening for the new account")
	kept, err := LoadKey(carDID)
	require.NoError(t, err)
	assert.True(t, kept.Equal(cur.key), "nor touches the old account's keystore entry")

	for name, tc := range map[string]struct {
		args moveArgs
		want string
	}{
		"a proof for the next era":     {move(v2(4, custodyKindMove, commitment), commitment), "custody proof"},
		"a proof of kind transfer":     {move(v2(3, custodyKindTransfer, commitment), commitment), "custody proof"},
		"a proof of another":           {move(v2(3, custodyKindMove, other), commitment), "custody proof"},
		"a v1 proof":                   {move(custodyProofBy(t, second, carDID, "did:dimo:second", 3), commitment), "custody proof"},
		"no proof":                     {move("", commitment), "--proof"},
		"the current era's":            {move(v2(3, custodyKindMove, era.Commitment), era.Commitment), "current era"},
		"a malformed commitment":       {move(v2(3, custodyKindMove, "c1:nope"), "c1:nope"), "--commitment"},
		"no commitment":                {move(v2(3, custodyKindMove, ""), ""), "--commitment"},
		"no custody key":               {moveArgs{Car: carDID, To: "did:dimo:second", Proof: "x", Commitment: commitment}, "--new-custody-key"},
		"a --to the directory lacks":   {moveArgs{Car: carDID, To: "did:dimo:nobody", NewKey: second.DIDKey(), Proof: "x", Commitment: commitment}, "not in the directory"},
		"a deactivated --to":           {moveArgs{Car: carDID, To: "did:dimo:gone", NewKey: second.DIDKey(), Proof: "x", Commitment: commitment}, "deactivated"},
		"a custody key that is a typo": {moveArgs{Car: carDID, To: "did:dimo:second", NewKey: "did:key:zNotAKey", Proof: "x", Commitment: commitment}, "--new-custody-key"},
	} {
		c, ops := carDirectoryAt(t, head, era)
		err := executeMove(context.Background(), c, &turnkeyFlags{}, tc.args, &bytes.Buffer{})
		require.Error(t, err, name)
		assert.Contains(t, err.Error(), tc.want, name)
		assert.Empty(t, *ops, "%s: nothing submitted", name)
	}
}

// A move through Turnkey signs with the head's custody account and creates
// none: the new key is the new account's.
func TestMove_Turnkey(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	f := newFakeTurnkey(t, 0)
	old := f.didKeyAt(t, "m/44'/60'/0'/0/0")
	c, ops := carDirectory(t, old)
	second, err := newFileSignerK1()
	require.NoError(t, err)
	_, commitment, err := newCommitment("did:dimo:second", 0, false)
	require.NoError(t, err)
	proof, err := second.SignDomain(context.Background(), didkey.DomainCustody, custodyAcceptanceV2(carDID, "did:dimo:second", 0, custodyKindMove, commitment))
	require.NoError(t, err)

	require.NoError(t, executeMove(context.Background(), c, tkFlags(f, false),
		moveArgs{Car: carDID, To: "did:dimo:second", NewKey: second.DIDKey(), Proof: proof, Commitment: commitment}, &bytes.Buffer{}))
	require.Len(t, *ops, 1)
	verifyOp(t, old, (*ops)[0])
	assert.Empty(t, f.created)

	// The onboarding credential signs no move.
	c, ops = carDirectory(t, old)
	err = executeMove(context.Background(), c, tkFlags(f, true),
		moveArgs{Car: carDID, To: "did:dimo:second", NewKey: second.DIDKey(), Proof: proof, Commitment: commitment}, &bytes.Buffer{})
	require.Error(t, err)
	assert.Empty(t, *ops)
}

// effectiveAt for a move or a transfer: now in whole seconds, but strictly
// after the era start, which the directory requires.
func TestEffectiveAfter(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 700_000_000, time.UTC)
	assert.Equal(t, "2026-12-13T12:00:00Z", effectiveAfter(nil, now))
	hourAgo := now.Add(-time.Hour)
	assert.Equal(t, "2026-12-13T12:00:00Z", effectiveAfter(&hourAgo, now))
	sameSecond := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	assert.Equal(t, "2026-12-13T12:00:01Z", effectiveAfter(&sameSecond, now))
	fractional := time.Date(2026, 12, 13, 12, 0, 0, 200_000_000, time.UTC)
	assert.Equal(t, "2026-12-13T12:00:01Z", effectiveAfter(&fractional, now))
	inZone := now.In(time.FixedZone("x", 3600))
	assert.Equal(t, "2026-12-13T12:00:00Z", effectiveAfter(nil, inZone))
}
