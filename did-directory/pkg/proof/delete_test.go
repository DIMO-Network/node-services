package proof

import (
	"context"
	"testing"

	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An offline proof refuses a hard-deleted car the way the host does: once the
// directory's era log marks the final era deleted, a proof inside that era no
// longer verifies, whether the verifier anchors on the directory or the
// proof carries the state itself. A soft delete, and a buyer's hard delete of
// a later era, leave it standing.
func TestProofHardDeletedRefused(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	commitment := f.state.Eras[0].Commitment

	hard := &control.State{
		DID: car, Eras: []control.Era{{Number: 0, Commitment: commitment, End: tp(day(25))}},
		Deactivated: true, HardDeleted: true,
	}
	_, err := Verify(ctx, roundTrip(t, f.proof), Anchors{Control: hard})
	assert.ErrorIs(t, err, delegation.ErrDeleted, "anchored on the directory")

	carried := roundTrip(t, f.proof)
	carried.Control = hard
	carried = roundTrip(t, carried)
	require.True(t, carried.Control.HardDeleted, "the state's JSON carries it")
	_, err = Evaluate(ctx, carried, Anchors{})
	assert.ErrorIs(t, err, delegation.ErrDeleted, "carried by the proof")

	soft := &control.State{
		DID: car, Eras: []control.Era{{Number: 0, Commitment: commitment, End: tp(day(25))}},
		Deactivated: true,
	}
	cov, err := Verify(ctx, roundTrip(t, f.proof), Anchors{Control: soft})
	require.NoError(t, err, "a soft delete")
	assert.Equal(t, f.proof.Coverage.Historical, cov.Historical)

	// Sold on day 18, then hard-deleted by the buyer: the org's grant reads
	// the org's era, which the buyer cannot delete.
	sold := &control.State{
		DID: car, Eras: []control.Era{
			{Number: 0, Commitment: commitment, End: tp(day(18))},
			{Number: 1, Commitment: "sha256:buyer", Start: tp(day(18)), End: tp(day(25))},
		},
		Deactivated: true, HardDeleted: true, HardDeletedFrom: tp(day(18)),
	}
	cov, err = Verify(ctx, roundTrip(t, f.proof), Anchors{Control: sold})
	require.NoError(t, err, "the seller's era")
	assert.Equal(t, f.proof.Coverage.Historical, cov.Historical)
}
