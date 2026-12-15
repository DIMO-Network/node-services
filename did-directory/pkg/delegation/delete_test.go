package delegation

import (
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// deleteCar is what the directory resolves from vehicle's tombstone at at:
// the final era closes and the DID is deactivated; a hard delete also marks
// the final era, from its start.
func (m *memResolver) deleteCar(vehicle string, at time.Time, hard bool) {
	st := m.states[vehicle]
	final := &st.Eras[len(st.Eras)-1]
	final.End = &at
	st.Deactivated = true
	if hard {
		st.HardDeleted = true
		st.HardDeletedFrom = final.Start
	}
}

// A car hard-deleted in its genesis era: every grant over it, every
// redelegation and its controller are refused, while the era is still in
// force (the tombstone's effectiveAt a few minutes ahead) as well as after.
// Somebody who never had the car is still simply not covered.
func TestHardDeletedRefusesFinalEra(t *testing.T) {
	r, e, u := avisFleet(t)
	parent := delegation(avis, fordPro, Covers{Vehicle: car}, "telemetry:read", "command:unlock")
	parent.Redelegate = Redelegate{Mode: RedelegateAttenuated, MaxDepth: 1}
	pu := uri(avis, "p")
	r.put(pu, parent, day(1))
	child := delegation(fordPro, integrator, Covers{Inherit: true}, "telemetry:read")
	child.Basis = []string{pu}
	cu := uri(fordPro, "c")
	r.put(cu, child, day(2))

	_, err := e.Coverage(ctx, cu, car, day(19))
	require.NoError(t, err, "before the delete")

	r.deleteCar(car, day(20), true)
	for _, at := range []time.Time{day(20).Add(-time.Minute), day(20), day(25)} {
		_, err = e.Coverage(ctx, u, car, at)
		assert.ErrorIs(t, err, ErrDeleted, "the fleet grant at %s", at)
		_, err = e.Authorize(ctx, u, fordCredit, "", car, []string{"telemetry:read"}, at)
		assert.ErrorIs(t, err, ErrDeleted, "authorized at %s", at)
		_, err = e.Authorize(ctx, pu, fordPro, "", car, []string{"command:unlock"}, at)
		assert.ErrorIs(t, err, ErrDeleted, "a live ability at %s", at)
		_, err = e.Coverage(ctx, cu, car, at)
		assert.ErrorIs(t, err, ErrDeleted, "the redelegation at %s", at)
		_, err = e.AuthorizeController(ctx, avis, nil, car, []string{"telemetry:read", "command:unlock"}, at)
		assert.ErrorIs(t, err, ErrDeleted, "the controller itself at %s", at)
	}

	_, err = e.AuthorizeController(ctx, insurer, nil, car, []string{"telemetry:read"}, day(25))
	assert.ErrorIs(t, err, ErrNotCovered, "a stranger never had it")
	assert.True(t, isRefusal(ErrDeleted), "an evaluation's answer, not a resolver failure")
}

// Sold from Avis to a buyer on day 20, then hard-deleted by the buyer on day
// 30: only the buyer's era is refused. Avis's grant that retains history
// keeps windows over Avis's era and nothing after it, as after the sale, and
// so does Avis as former controller; the buyer's grants and the buyer as
// controller are refused.
func TestHardDeleteKeepsPriorOwnerEra(t *testing.T) {
	r, e, u := avisFleet(t)
	drop := delegation(avis, insurer, Covers{Vehicle: car}, "telemetry:read")
	drop.AfterTransfer = Drop
	du := uri(avis, "drop")
	r.put(du, drop, day(2))

	r.addEra(t, car, buyer, tp(day(20)))
	bg := delegation(buyer, integrator, Covers{Vehicle: car}, "telemetry:read", "command:unlock")
	bu := uri(buyer, "bg")
	r.put(bu, bg, day(21))
	cov, err := e.Coverage(ctx, bu, car, day(25))
	require.NoError(t, err, "before the delete")
	assert.Equal(t, Span(tp(day(20)), nil), cov.Historical["telemetry:read"])

	r.deleteCar(car, day(30), true)
	at := day(31)

	cov, err = e.Coverage(ctx, u, car, at)
	require.NoError(t, err, "the seller's grant")
	assert.Equal(t, Span(tp(day(3)), tp(day(20))), cov.Historical["telemetry:read"])
	assert.Equal(t, Span(tp(day(3)), tp(day(20))), cov.Historical["location:precise"])
	assert.Empty(t, cov.Live)
	cov, err = e.Authorize(ctx, u, fordCredit, "", car, []string{"telemetry:read"}, at)
	require.NoError(t, err)
	assert.Equal(t, Span(tp(day(3)), tp(day(20))), cov.Historical["telemetry:read"], "nothing after the sale")

	cov, err = e.AuthorizeController(ctx, avis, nil, car, []string{"telemetry:read"}, at)
	require.NoError(t, err, "the seller as former controller")
	assert.Equal(t, Span(nil, tp(day(20))), cov.Historical["telemetry:read"])

	_, err = e.Coverage(ctx, du, car, at)
	assert.ErrorIs(t, err, ErrNotCovered, "drop ended at the sale, as it would have anyway")

	_, err = e.Coverage(ctx, bu, car, at)
	assert.ErrorIs(t, err, ErrDeleted, "the buyer's grant")
	_, err = e.Authorize(ctx, bu, integrator, "", car, []string{"telemetry:read"}, at)
	assert.ErrorIs(t, err, ErrDeleted)
	_, err = e.AuthorizeController(ctx, buyer, nil, car, []string{"telemetry:read"}, at)
	assert.ErrorIs(t, err, ErrDeleted, "the buyer as controller")

	// The controller search goes on past a deleted era: a member of Avis who
	// is also the buyer reads Avis's era through Avis.
	r.role(avis, buyer, Covers{Inherit: true}, []string{"telemetry:read"}, day(1))
	r.role(avis, alice, Covers{Inherit: true}, []string{"telemetry:read"}, day(1))
	for _, caller := range []string{buyer, alice} {
		cov, err = e.AuthorizeController(ctx, caller, []string{avis}, car, []string{"telemetry:read"}, at)
		require.NoError(t, err, caller)
		assert.Equal(t, Span(nil, tp(day(20))), cov.Historical["telemetry:read"], caller)
		assert.Equal(t, []string{ControlURI(avis, car)}, cov.Chain, caller)
	}
}

// A soft delete, and a tombstone with no marker, change nothing: the final
// era closes at the tombstone and every grant that retains history keeps it
// up to there, the controller's included; drop grants end, as at a sale.
func TestSoftDeleteHistoryUnchanged(t *testing.T) {
	r, e, u := avisFleet(t)
	r.addEra(t, car, buyer, tp(day(20)))
	bg := delegation(buyer, integrator, Covers{Vehicle: car}, "telemetry:read", "command:unlock")
	bu := uri(buyer, "bg")
	r.put(bu, bg, day(21))
	bd := delegation(buyer, insurer, Covers{Vehicle: car}, "telemetry:read")
	bd.AfterTransfer = Drop
	bdu := uri(buyer, "drop")
	r.put(bdu, bd, day(21))

	r.deleteCar(car, day(30), false)
	at := day(31)

	cov, err := e.Coverage(ctx, u, car, at)
	require.NoError(t, err)
	assert.Equal(t, Span(tp(day(3)), tp(day(20))), cov.Historical["telemetry:read"])

	cov, err = e.Coverage(ctx, bu, car, at)
	require.NoError(t, err)
	assert.Equal(t, Span(tp(day(20)), tp(day(30))), cov.Historical["telemetry:read"])
	assert.Empty(t, cov.Live)

	cov, err = e.AuthorizeController(ctx, buyer, nil, car, []string{"telemetry:read", "command:unlock"}, at)
	require.NoError(t, err)
	assert.Equal(t, Span(tp(day(20)), tp(day(30))), cov.Historical["telemetry:read"])
	assert.Empty(t, cov.Live)

	_, err = e.Coverage(ctx, bdu, car, at)
	assert.ErrorIs(t, err, ErrNotCovered)
}

// A revocation window the deleted era carries still voids a root committed
// inside it, although that era is then refused anyway (ruling 7): the window
// check runs over every era the root's author controlled before the deleted
// era is dropped. Here the window reaches Avis's root only through the
// deleted era: Hertz's revoke_since raised it in era 1 and re-committed
// control to Avis, so era 2 carries it and Avis's era 0 does not. Dropping the
// deleted era first would hand the forged root Avis's era 0.
func TestHardDeleteRevocationWindowStillVoids(t *testing.T) {
	r, e, u := avisFleet(t)
	r.addEra(t, car, "did:dimo:hertz", tp(day(10)))
	r.addEra(t, car, avis, tp(day(14)))
	w := control.Revocation{From: day(12), To: day(14)}
	r.states[car].Eras[1].Revocations = []control.Revocation{w}
	r.states[car].Eras[2].Revocations = []control.Revocation{w}
	r.deleteCar(car, day(20), true)

	r.records[u].CommittedAt = day(13)
	_, err := e.Coverage(ctx, u, car, day(21))
	assert.ErrorIs(t, err, ErrNotCovered, "committed inside the window: void, not Avis's era 0")
	assert.ErrorContains(t, err, "revocation window")

	r.records[u].CommittedAt = day(2)
	cov, err := e.Coverage(ctx, u, car, day(21))
	require.NoError(t, err, "committed before the window")
	assert.Equal(t, Span(tp(day(3)), tp(day(10))), cov.Historical["telemetry:read"], "era 0 only")
}

// deleteCarFrom is a hard delete whose HardDeletedFrom the resolver walk
// (control.ResolveControlState) would have set: from, or nil for the whole
// history.
func (m *memResolver) deleteCarFrom(vehicle string, at time.Time, from *time.Time) {
	m.deleteCar(vehicle, at, true)
	m.states[vehicle].HardDeletedFrom = from
}

// sold is Avis's car sold to the buyer on day 10 and hard-deleted by the
// buyer on day 20, with the seller's grant retaining history. erasable says
// whether the seller consented in the transfer (the walk reaches era 0 and
// HardDeletedFrom is nil) or not (the walk stops at the buyer's era).
func soldAndDeleted(t *testing.T, erasable bool) (*Evaluator, string) {
	r, e, u := avisFleet(t)
	r.addEra(t, car, buyer, tp(day(10)))
	if erasable {
		r.deleteCarFrom(car, day(20), nil)
	} else {
		r.deleteCarFrom(car, day(20), tp(day(10)))
	}
	return e, u
}

func TestRoot_ErasableSaleHardDeleteRefusesSellerEra(t *testing.T) {
	e, u := soldAndDeleted(t, true)
	_, err := e.Coverage(ctx, u, car, day(21))
	require.ErrorIs(t, err, ErrDeleted, "the seller's grant")
	assert.ErrorContains(t, err, "era 0", "names the refused era")
	_, err = e.AuthorizeController(ctx, avis, nil, car, []string{"telemetry:read"}, day(21))
	assert.ErrorIs(t, err, ErrDeleted, "the seller's controller root")
}

func TestRoot_ProtectedSaleHardDeleteKeepsSellerEra(t *testing.T) {
	e, u := soldAndDeleted(t, false)
	cov, err := e.Coverage(ctx, u, car, day(21))
	require.NoError(t, err)
	assert.Equal(t, Span(tp(day(3)), tp(day(10))), cov.Historical["telemetry:read"])
	cov, err = e.AuthorizeController(ctx, avis, nil, car, []string{"telemetry:read"}, day(21))
	require.NoError(t, err)
	assert.Equal(t, Span(nil, tp(day(10))), cov.Historical["telemetry:read"])
	_, err = e.AuthorizeController(ctx, buyer, nil, car, []string{"telemetry:read"}, day(21))
	assert.ErrorIs(t, err, ErrDeleted, "the buyer's own era")
}

// revoke_since, then a hard delete: the walk reaches back over the era the
// rotation opened, because the same controller held the era before, so the
// owner's pre-rotation era is refused too. A protected sale in between
// stops the walk and the seller's era survives.
func TestHardDeleteAfterRevokeSinceRefusesPreRotationEra(t *testing.T) {
	r, e, u := avisFleet(t)
	r.addEra(t, car, avis, tp(day(10)))
	w := control.Revocation{From: day(8), To: day(10)}
	r.states[car].Eras[0].Revocations = []control.Revocation{w}
	r.states[car].Eras[1].Revocations = []control.Revocation{w}
	r.deleteCarFrom(car, day(20), nil) // the walk reaches genesis

	_, err := e.Coverage(ctx, u, car, day(21))
	assert.ErrorIs(t, err, ErrDeleted, "the pre-rotation era is refused too")
	_, err = e.AuthorizeController(ctx, avis, nil, car, []string{"telemetry:read"}, day(21))
	assert.ErrorIs(t, err, ErrDeleted, "the controller's too")
}

func TestHardDeleteAfterProtectedSaleKeepsSellerEraBeforeRotation(t *testing.T) {
	r, e, u := avisFleet(t)
	r.addEra(t, car, buyer, tp(day(10)))
	r.addEra(t, car, buyer, tp(day(15)))
	w := control.Revocation{From: day(13), To: day(15)}
	r.states[car].Eras[1].Revocations = []control.Revocation{w}
	r.states[car].Eras[2].Revocations = []control.Revocation{w}
	r.deleteCarFrom(car, day(20), tp(day(10))) // stops at the protected sale

	cov, err := e.Coverage(ctx, u, car, day(21))
	require.NoError(t, err)
	assert.Equal(t, Span(tp(day(3)), tp(day(10))), cov.Historical["telemetry:read"], "the seller's era survives")
	_, err = e.AuthorizeController(ctx, buyer, nil, car, []string{"telemetry:read"}, day(21))
	assert.ErrorIs(t, err, ErrDeleted)
}
