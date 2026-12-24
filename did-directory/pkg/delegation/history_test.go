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
