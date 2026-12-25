package delegation

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// noHolds is a resolver that can't say who holds a vehicle.
type noHolds struct{ *memResolver }

var errHolds = errors.New("the holds can't be read")

func (noHolds) Exclusives(context.Context, string, time.Time) ([]ExclusiveHold, error) {
	return nil, errHolds
}

// A hold is of live abilities. Who asks for history only is answered without looking
// for one, also by a grant that has both; who asks for a live ability as well is not.
func TestAuthorize_HistoryWaitsForNoHold(t *testing.T) {
	r := newResolver()
	r.parties[renter] = Party{Kind: KindPerson}
	r.control(t, car, avis)
	u := uri(avis, "both")
	r.put(u, delegation(avis, renter, Covers{Vehicle: car}, "telemetry:read", "command:unlock"), day(1))
	e := &Evaluator{Resolver: noHolds{r}}

	cov, err := e.Authorize(ctx, u, renter, "", car, []string{"telemetry:read"}, day(5))
	require.NoError(t, err)
	assert.Contains(t, cov.Historical, "telemetry:read")
	assert.Empty(t, cov.Live)

	for _, abilities := range [][]string{{"command:unlock"}, {"telemetry:read", "command:unlock"}, {"command:unlock", "telemetry:read"}} {
		_, err = e.Authorize(ctx, u, renter, "", car, abilities, day(5))
		assert.ErrorIs(t, err, errHolds, "%v", abilities)
	}
	_, err = e.Coverage(ctx, u, car, day(5))
	assert.ErrorIs(t, err, errHolds, "all of what the grant gives now")
}

// A booking gives no history before the pick-up. While somebody else has the vehicle,
// that is said to be the reason: whoever asks may wait for it to end. When there are
// too many holds to read, the refusal is the one without a reason. When they can't be read
// just now there is no answer, as whoever hears a refusal doesn't ask again.
func TestAuthorize_HistoryRefusedWhileSomebodyElseDrives(t *testing.T) {
	const next = "did:dimo:next"
	r := newResolver()
	r.parties[renter], r.parties[next] = Party{Kind: KindPerson}, Party{Kind: KindPerson}
	r.control(t, car, avis)
	booking := func(to, key string) string {
		rec := delegation(avis, to, Covers{Vehicle: car}, "telemetry:read", "command:unlock")
		rec.NarrowToCustody, rec.Exclusive = true, []string{"command:unlock"}
		u := uri(avis, key)
		r.put(u, rec, day(1))
		return u
	}
	waiting := booking(next, "next")
	e := &Evaluator{Resolver: r}
	ask := func(e *Evaluator, u, who string, abilities ...string) error {
		_, err := e.Authorize(ctx, u, who, "", car, abilities, day(5))
		return err
	}
	assert.Equal(t, ErrNotCovered, ask(e, waiting, next, "telemetry:read"), "nobody has it")

	r.hold(car, renter, day(3), nil)
	driving := booking(renter, "now")
	r.records[driving].CommittedAt = day(2)
	var hold *ExclusiveHoldError
	require.ErrorAs(t, ask(e, waiting, next, "telemetry:read"), &hold)
	assert.Equal(t, []string{"command:unlock"}, hold.Suspended)
	assert.NoError(t, ask(e, driving, renter, "telemetry:read"))
	assert.Equal(t, ErrNotCovered, ask(e, waiting, next, "location:precise"), "the booking never had that")
	tooMuch := func(err error) bool { return errors.Is(err, errHolds) }
	assert.Equal(t, ErrNotCovered, ask(&Evaluator{Resolver: noHolds{r}, TooMuch: tooMuch}, waiting, next, "telemetry:read"))
	assert.ErrorIs(t, ask(&Evaluator{Resolver: noHolds{r}}, waiting, next, "telemetry:read"), errHolds)
	assert.ErrorIs(t, ask(&Evaluator{Resolver: noHolds{r}, TooMuch: func(error) bool { return false }}, waiting, next, "telemetry:read"), errHolds)
	assert.ErrorIs(t, ask(&Evaluator{Resolver: noHolds{r}}, waiting, next, "command:unlock"), errHolds)

	// What is read for the reason alone is read with the context that is for it.
	type key struct{}
	seen := 0
	e.ForReason = func(ctx context.Context) context.Context { seen++; return context.WithValue(ctx, key{}, true) }
	require.Error(t, ask(e, waiting, next, "telemetry:read"))
	assert.Equal(t, 1, seen)
	require.Error(t, ask(e, waiting, next, "command:unlock"))
	require.NoError(t, ask(e, driving, renter, "telemetry:read"))
	assert.Equal(t, 1, seen)
}
