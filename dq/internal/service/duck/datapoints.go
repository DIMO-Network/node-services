package duck

import (
	"errors"
	"fmt"
)

// NarrowQueryHint tells a caller whose signals query is too large what to
// do instead.
const NarrowQueryHint = "use a larger interval, a shorter range or fewer signals, or read raw events through the fetch API for bulk data"

// TooManyDataPointsError is returned when an aggregated signals query
// produces more rows than the configured cap. Each row is one data point:
// one time bucket for one requested aggregation.
type TooManyDataPointsError struct {
	Limit int
}

func (e *TooManyDataPointsError) Error() string {
	return fmt.Sprintf("query returns more than %d data points (time buckets with data × requested signals): %s", e.Limit, NarrowQueryHint)
}

// IsTooManyDataPoints reports whether err is a TooManyDataPointsError.
func IsTooManyDataPoints(err error) bool {
	var tooMany *TooManyDataPointsError
	return errors.As(err, &tooMany)
}
