package did

import (
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// moveAfter is a dimo_move after head at at: it commits controller to era,
// hands custody to a new key and keeps the rest of head's state, without a
// prior-era marker head may carry.
func moveAfter(t *testing.T, head *Operation, controller string, era uint64, at time.Time) *Operation {
	t.Helper()
	_, custody := generateTestKey(t)
	return &Operation{
		Type:                OpTypeMove,
		RotationKeys:        []string{custody},
		VerificationMethods: head.VerificationMethods,
		AlsoKnownAs:         head.AlsoKnownAs,
		Services:            withoutPriorEra(head.Services),
		ControlCommitment:   ptr(testCommitment(t, controller, era)),
		EffectiveAt:         ptr(at.Format(time.RFC3339)),
		Prev:                ptr("cid"),
		Sig:                 "sig",
	}
}

func TestValidateUpdate_Move(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	head := controlledGenesis(t)
	move := moveAfter(t, head, "did:dimo:second-account", 0, now)
	require.NoError(t, ValidateUpdate(move))

	for label, c := range map[string]struct {
		edit func(*Operation)
		want string
	}{
		"no rotation keys": {func(o *Operation) { o.RotationKeys = nil }, "rotation keys"},
		"no commitment":    {func(o *Operation) { o.ControlCommitment = nil }, "controlCommitment"},
		"bad commitment":   {func(o *Operation) { o.ControlCommitment = ptr("did:dimo:second-account") }, "invalid controlCommitment"},
		"revokeSince":      {func(o *Operation) { o.RevokeSince = ptr(now.Add(-time.Hour).Format(time.RFC3339)) }, "revokeSince"},
		"no effectiveAt":   {func(o *Operation) { o.EffectiveAt = nil }, "effectiveAt is required"},
		"effectiveAt not RFC 3339": {func(o *Operation) { o.EffectiveAt = ptr("2026-12-13 12:00:00") },
			"invalid effectiveAt"},
		"a rotation key that does not decode": {func(o *Operation) { o.RotationKeys = []string{"did:key:zNotAKey"} },
			"invalid rotation key"},
		"verification methods": {func(o *Operation) { o.VerificationMethods = map[string]string{"signing": o.RotationKeys[0]} },
			"must not have verification methods"},
	} {
		t.Run(label, func(t *testing.T) {
			op := *move
			c.edit(&op)
			err := ValidateUpdate(&op)
			require.Error(t, err)
			assert.Contains(t, err.Error(), c.want)
		})
	}
}

// A move needs a live controlled DID with a current era, keeps everything but
// the custody material, sets a commitment other than the era's, and is dated
// now and after the era began.
func TestValidateTransition_Move(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	head := controlledGenesis(t)
	state := ResolveControlState("did:dimo:car", []Operation{*head})
	move := moveAfter(t, head, "did:dimo:second-account", 0, now)
	require.NoError(t, ValidateUpdate(move))
	require.NoError(t, ValidateTransition(head, state, move, now))

	t.Run("an uncontrolled DID", func(t *testing.T) {
		key, k := generateTestKey(t)
		person := &Operation{Type: OpTypeCreate, RotationKeys: []string{k}, VerificationMethods: map[string]string{"signing": k},
			AlsoKnownAs: []string{}, Services: map[string]Service{}}
		person.Sig = signOperation(t, key, person)
		op := *move
		op.VerificationMethods = person.VerificationMethods
		err := ValidateTransition(person, ResolveControlState("did:dimo:person", []Operation{*person}), &op, now)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "controlled DID")
	})

	t.Run("a deactivated DID", func(t *testing.T) {
		tomb := tombstoneAt(now.Add(-time.Minute), map[string]Service{})
		dead := ResolveControlState("did:dimo:car", []Operation{*head, tomb})
		require.True(t, dead.Deactivated)
		err := ValidateTransition(&tomb, dead, move, now)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "deactivated")

		// The state alone says so too: no current era to move.
		err = ValidateTransition(head, dead, move, now)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "controlled DID")
	})

	t.Run("the same commitment", func(t *testing.T) {
		op := *move
		op.ControlCommitment = head.ControlCommitment
		err := ValidateTransition(head, state, &op, now)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "different controlCommitment")
	})

	for label, at := range map[string]time.Time{
		"effectiveAt an hour ago":       now.Add(-time.Hour),
		"effectiveAt past the skew":     now.Add(-MaxClockSkew - time.Second),
		"effectiveAt ahead of the skew": now.Add(MaxClockSkew + time.Second),
	} {
		t.Run(label, func(t *testing.T) {
			op := *move
			op.EffectiveAt = ptr(at.Format(time.RFC3339))
			err := ValidateTransition(head, state, &op, now)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "within")
		})
	}

	// The commitment dropped is refused here as well as by ValidateUpdate, so a
	// transition check never dereferences a missing one.
	for label, edit := range map[string]func(*Operation){
		"changed alsoKnownAs":    func(o *Operation) { o.AlsoKnownAs = []string{"at://other"} },
		"an added service":       func(o *Operation) { o.Services = map[string]Service{"x": {Type: "Other", Endpoint: "y"}} },
		"a verification method":  func(o *Operation) { o.VerificationMethods = map[string]string{"signing": o.RotationKeys[0]} },
		"the commitment dropped": func(o *Operation) { o.ControlCommitment = nil },
	} {
		t.Run(label, func(t *testing.T) {
			op := *move
			edit(&op)
			err := ValidateTransition(head, state, &op, now)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "only rotate")
		})
	}
}

// effectiveAt is strictly after the start of the era it moves, as a
// transfer's is: within the skew and at or before the start is refused.
func TestValidateTransition_MoveAfterEraStart(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	start := now.Add(-time.Minute)
	genesis := controlledGenesis(t)
	transfer := Operation{
		Type: OpTypeTransfer, AlsoKnownAs: []string{}, Services: map[string]Service{},
		RotationKeys:      genesis.RotationKeys,
		ControlCommitment: ptr(testCommitment(t, "did:dimo:buyer", 1)),
		EffectiveAt:       ptr(start.Format(time.RFC3339)), Prev: ptr("cid"),
	}
	state := ResolveControlState("did:dimo:car", []Operation{*genesis, transfer})

	for label, c := range map[string]struct {
		at time.Time
		ok bool
	}{
		"before the era start": {start.Add(-time.Minute), false},
		"at the era start":     {start, false},
		"after the era start":  {start.Add(time.Second), true},
		"now":                  {now, true},
	} {
		t.Run(label, func(t *testing.T) {
			move := moveAfter(t, &transfer, "did:dimo:buyer-second-account", 1, c.at)
			err := ValidateTransition(&transfer, state, move, now)
			if c.ok {
				assert.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), "after the current era start")
		})
	}
}

// A move straight after an erasable transfer: the head carries the prior-era
// marker, the move must not (ValidateTransferMarker), and the marker is not a
// change of state, so the move is accepted. A move that keeps the marker is
// refused at submission.
func TestValidateTransition_MoveAfterErasableTransfer(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	genesis := controlledGenesis(t)
	transfer := Operation{
		Type: OpTypeTransfer, AlsoKnownAs: []string{},
		Services:          priorEra(control.PriorEraErasable),
		RotationKeys:      genesis.RotationKeys,
		ControlCommitment: ptr(testCommitment(t, "did:dimo:buyer", 1)),
		EffectiveAt:       ptr(now.Add(-time.Minute).Format(time.RFC3339)), Prev: ptr("cid"),
	}
	state := ResolveControlState("did:dimo:car", []Operation{*genesis, transfer})

	move := moveAfter(t, &transfer, "did:dimo:buyer-second-account", 1, now)
	assert.Empty(t, move.Services)
	require.NoError(t, ValidateUpdate(move))
	require.NoError(t, ValidateTransferMarker(move, &transfer))
	require.NoError(t, ValidateTransition(&transfer, state, move, now))

	kept := *move
	kept.Services = priorEra(control.PriorEraErasable)
	err := ValidateTransferMarker(&kept, &transfer)
	require.Error(t, err)
	assert.Contains(t, err.Error(), control.PriorEraServiceID)
}

// A move's commitment must be one no operation in the car's log has carried:
// an era's earlier commitment would let an opening its old holder kept verify
// again, and another era's is never the era's. Only moves are checked.
func TestValidateMoveCommitment(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	genesis := controlledGenesis(t)
	c0 := *genesis.ControlCommitment
	first := moveAfter(t, genesis, "did:dimo:second-account", 0, now.Add(-time.Hour))
	c1 := *first.ControlCommitment
	transfer := Operation{
		Type: OpTypeTransfer, AlsoKnownAs: []string{}, Services: map[string]Service{},
		ControlCommitment: ptr(testCommitment(t, "did:dimo:buyer", 1)),
		EffectiveAt:       ptr(now.Add(-30 * time.Minute).Format(time.RFC3339)), Prev: ptr("cid"),
	}
	log := []Operation{*genesis, *first, transfer}

	fresh := moveAfter(t, &transfer, "did:dimo:buyer-second-account", 1, now)
	require.NoError(t, ValidateMoveCommitment(log, fresh))

	for label, c := range map[string]string{
		"the genesis commitment":           c0,
		"a commitment an earlier move set": c1,
		"the current era's own commitment": *transfer.ControlCommitment,
	} {
		t.Run(label, func(t *testing.T) {
			op := *fresh
			op.ControlCommitment = ptr(c)
			err := ValidateMoveCommitment(log, &op)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "already held")
		})
	}

	t.Run("other operation types are not its to check", func(t *testing.T) {
		op := transfer
		op.ControlCommitment = ptr(c0)
		require.NoError(t, ValidateMoveCommitment(log, &op))
	})
	t.Run("a move without a commitment is ValidateUpdate's to refuse", func(t *testing.T) {
		op := *fresh
		op.ControlCommitment = nil
		require.NoError(t, ValidateMoveCommitment(log, &op))
	})
}

// A move replaces the current era's commitment and nothing else: no era is
// added, and the number, start, end and revocation windows stay.
func TestResolveControlState_Move(t *testing.T) {
	sold := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	moved := time.Date(2026, 7, 1, 0, 0, 0, 0, time.UTC)
	genesis := controlledGenesis(t)
	c0 := *genesis.ControlCommitment

	t.Run("genesis-move", func(t *testing.T) {
		move := moveAfter(t, genesis, "did:dimo:second-account", 0, moved)
		st := ResolveControlState("did:dimo:car", []Operation{*genesis, *move})
		require.Len(t, st.Eras, 1)
		e := st.Eras[0]
		assert.Equal(t, uint64(0), e.Number)
		assert.Nil(t, e.Start)
		assert.Nil(t, e.End)
		assert.Empty(t, e.Revocations)
		assert.Equal(t, *move.ControlCommitment, e.Commitment)
		assert.NotEqual(t, c0, e.Commitment)
		assert.False(t, st.Deactivated)
		assert.Equal(t, &st.Eras[0], st.Current())
	})

	transfer := Operation{
		Type: OpTypeTransfer, AlsoKnownAs: []string{}, Services: map[string]Service{},
		ControlCommitment: ptr(testCommitment(t, "did:dimo:buyer", 1)),
		EffectiveAt:       ptr(sold.Format(time.RFC3339)), Prev: ptr("cid"),
	}

	t.Run("genesis-transfer-move", func(t *testing.T) {
		move := moveAfter(t, &transfer, "did:dimo:buyer-second-account", 1, moved)
		st := ResolveControlState("did:dimo:car", []Operation{*genesis, transfer, *move})
		require.Len(t, st.Eras, 2)
		assert.Equal(t, c0, st.Eras[0].Commitment, "the seller's era is untouched")
		assert.Equal(t, sold, *st.Eras[0].End)
		e := st.Eras[1]
		assert.Equal(t, uint64(1), e.Number)
		assert.Equal(t, sold, *e.Start, "the era still starts at the sale")
		assert.Nil(t, e.End)
		assert.Equal(t, *move.ControlCommitment, e.Commitment)
	})

	t.Run("genesis-move-transfer", func(t *testing.T) {
		move := moveAfter(t, genesis, "did:dimo:second-account", 0, sold.Add(-time.Hour))
		st := ResolveControlState("did:dimo:car", []Operation{*genesis, *move, transfer})
		require.Len(t, st.Eras, 2)
		assert.Equal(t, *move.ControlCommitment, st.Eras[0].Commitment, "the era the sale closes is the moved one")
		assert.Equal(t, sold, *st.Eras[0].End)
		assert.Equal(t, *transfer.ControlCommitment, st.Eras[1].Commitment)
	})

	t.Run("genesis-revokeSince-move", func(t *testing.T) {
		issued := time.Date(2026, 9, 2, 0, 0, 0, 0, time.UTC)
		revoke := Operation{
			Type: OpTypeRevokeSince, AlsoKnownAs: []string{}, Services: map[string]Service{},
			ControlCommitment: ptr(testCommitment(t, "did:dimo:avis", 1)),
			RevokeSince:       ptr(issued.Add(-24 * time.Hour).Format(time.RFC3339)),
			EffectiveAt:       ptr(issued.Format(time.RFC3339)), Prev: ptr("cid"),
		}
		before := ResolveControlState("did:dimo:car", []Operation{*genesis, revoke})
		move := moveAfter(t, &revoke, "did:dimo:second-account", 1, issued.Add(time.Hour))
		st := ResolveControlState("did:dimo:car", []Operation{*genesis, revoke, *move})
		require.Len(t, st.Eras, 2)
		assert.Equal(t, before.Eras[0], st.Eras[0])
		want := before.Eras[1]
		want.Commitment = *move.ControlCommitment
		assert.Equal(t, want, st.Eras[1], "only the commitment changes; the window travels on")
		require.Len(t, st.Eras[1].Revocations, 1)
	})

	t.Run("two moves", func(t *testing.T) {
		first := moveAfter(t, genesis, "did:dimo:second-account", 0, moved)
		second := moveAfter(t, first, "did:dimo:third-account", 0, moved.Add(time.Hour))
		st := ResolveControlState("did:dimo:car", []Operation{*genesis, *first, *second})
		require.Len(t, st.Eras, 1)
		assert.Equal(t, *second.ControlCommitment, st.Eras[0].Commitment)
	})

	// Resolution is total over what a store may hold: rows submission would
	// refuse change nothing.
	t.Run("after a tombstone", func(t *testing.T) {
		tomb := tombstoneAt(moved, map[string]Service{})
		move := moveAfter(t, genesis, "did:dimo:second-account", 0, moved.Add(time.Hour))
		st := ResolveControlState("did:dimo:car", []Operation{*genesis, tomb, *move})
		require.Len(t, st.Eras, 1)
		assert.Equal(t, c0, st.Eras[0].Commitment)
		assert.True(t, st.Deactivated)
	})
	t.Run("without a commitment", func(t *testing.T) {
		move := moveAfter(t, genesis, "did:dimo:second-account", 0, moved)
		move.ControlCommitment = nil
		st := ResolveControlState("did:dimo:car", []Operation{*genesis, *move})
		require.Len(t, st.Eras, 1)
		assert.Equal(t, c0, st.Eras[0].Commitment)
	})
	// As a transfer or a revoke_since whose timestamps do not parse is
	// skipped, so is a move: the SDK's erasOf reads the same rows the same way.
	t.Run("without a parsable effectiveAt", func(t *testing.T) {
		for label, at := range map[string]*string{
			"absent":          nil,
			"empty":           ptr(""),
			"not RFC 3339":    ptr("2026-07-01 00:00:00"),
			"a date, no time": ptr("2026-07-01"),
		} {
			move := moveAfter(t, genesis, "did:dimo:second-account", 0, moved)
			move.EffectiveAt = at
			st := ResolveControlState("did:dimo:car", []Operation{*genesis, *move})
			require.Len(t, st.Eras, 1, label)
			assert.Equal(t, c0, st.Eras[0].Commitment, label)
		}
	})
	t.Run("on an uncontrolled DID", func(t *testing.T) {
		key, k := generateTestKey(t)
		person := &Operation{Type: OpTypeCreate, RotationKeys: []string{k}, VerificationMethods: map[string]string{"signing": k}}
		person.Sig = signOperation(t, key, person)
		move := moveAfter(t, person, "did:dimo:x", 0, moved)
		st := ResolveControlState("did:dimo:person", []Operation{*person, *move})
		assert.Empty(t, st.Eras)
	})
}
