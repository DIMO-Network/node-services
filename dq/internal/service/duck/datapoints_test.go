package duck

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/dq/internal/graph/model"
	"github.com/DIMO-Network/node-services/dq/internal/opbudget"
	"github.com/stretchr/testify/require"
)

// The data point cap counts rows as they stream from DuckDB: a result at the
// cap is served, one row over is refused with TooManyDataPointsError.
func TestAggregatedSignals_DataPointCapBoundary(t *testing.T) {
	q := setupAggFixtures(t)
	src := srcOne
	// 3 buckets with data x 6 aggregations = 18 rows (see
	// TestGetAggregatedSignalsFloatAggregations).
	const n = 18
	aggArgs := floatArgsAggArgs(t, d1(t, "00:00:00"), d1(t, "00:05:00"), time.Minute, &src, []model.FloatSignalArgs{
		{Name: sigSpeed, Agg: model.FloatAggregationAvg},
		{Name: sigSpeed, Agg: model.FloatAggregationMin},
		{Name: sigSpeed, Agg: model.FloatAggregationMax},
		{Name: sigSpeed, Agg: model.FloatAggregationFirst},
		{Name: sigSpeed, Agg: model.FloatAggregationLast},
		{Name: sigSpeed, Agg: model.FloatAggregationMed},
	})
	ctx := context.Background()

	rows, err := q.WithMaxDataPoints(n).GetAggregatedSignals(ctx, testSubject1, aggArgs)
	require.NoError(t, err)
	require.Len(t, rows, n)

	rows, err = q.WithMaxDataPoints(n-1).GetAggregatedSignals(ctx, testSubject1, aggArgs)
	require.Nil(t, rows)
	require.True(t, IsTooManyDataPoints(err), "got %v", err)
	require.ErrorContains(t, err, fmt.Sprintf("query returns more than %d data points (time buckets with data × requested signals): ", n-1))
	require.ErrorContains(t, err, NarrowQueryHint)

	// The pool still serves reads after the cancelled query.
	rows, err = q.WithMaxDataPoints(0).GetAggregatedSignals(ctx, testSubject1, aggArgs)
	require.NoError(t, err)
	require.Len(t, rows, n)
}

// Two calls in one operation share its budget: each fits the cap alone, the
// second pushes the operation over it. Without a budget each call has its own.
func TestAggregatedSignals_DataPointCapPerOperation(t *testing.T) {
	q := setupAggFixtures(t).WithMaxDataPoints(30)
	src := srcOne
	// 18 rows per call (3 buckets x 6 aggregations).
	aggArgs := floatArgsAggArgs(t, d1(t, "00:00:00"), d1(t, "00:05:00"), time.Minute, &src, []model.FloatSignalArgs{
		{Name: sigSpeed, Agg: model.FloatAggregationAvg},
		{Name: sigSpeed, Agg: model.FloatAggregationMin},
		{Name: sigSpeed, Agg: model.FloatAggregationMax},
		{Name: sigSpeed, Agg: model.FloatAggregationFirst},
		{Name: sigSpeed, Agg: model.FloatAggregationLast},
		{Name: sigSpeed, Agg: model.FloatAggregationMed},
	})

	op := opbudget.With(context.Background())
	rows, err := q.GetAggregatedSignals(op, testSubject1, aggArgs)
	require.NoError(t, err)
	require.Len(t, rows, 18)
	rows, err = q.GetAggregatedSignals(op, testSubject1, aggArgs)
	require.Nil(t, rows)
	require.True(t, IsTooManyDataPoints(err), "got %v", err)
	require.ErrorContains(t, err, "more than 30 data points")

	for range 2 {
		rows, err = q.GetAggregatedSignals(context.Background(), testSubject1, aggArgs)
		require.NoError(t, err)
		require.Len(t, rows, 18)
	}
}

func TestIsTooManyDataPoints(t *testing.T) {
	require.True(t, IsTooManyDataPoints(fmt.Errorf("wrapped: %w", &TooManyDataPointsError{Limit: 5})))
	require.False(t, IsTooManyDataPoints(fmt.Errorf("other")))
	require.False(t, IsTooManyDataPoints(nil))
}
