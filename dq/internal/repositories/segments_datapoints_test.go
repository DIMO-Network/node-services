package repositories

import (
	"context"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/dq/internal/graph/model"
	"github.com/DIMO-Network/node-services/dq/internal/service/duck"
	"github.com/DIMO-Network/node-services/dq/internal/service/qtypes"
	"github.com/DIMO-Network/server-garage/pkg/gql/errorhandler"
	"github.com/stretchr/testify/require"
	"github.com/vektah/gqlparser/v2/gqlerror"
)

// The data point cap is per operation, so a segment summary can hit it after
// a signals root spent the budget; the caller gets the coded bad request.
func TestSegmentSummary_TooManyDataPointsIsBadRequest(t *testing.T) {
	fake := &fakePrimary{fakeBackend: fakeBackend{
		getAggregatedSignals: func(context.Context, string, *model.AggregatedSignalArgs) ([]*qtypes.AggSignal, error) {
			return nil, &duck.TooManyDataPointsError{Limit: 5}
		},
	}}
	r, err := NewRepository(fake)
	require.NoError(t, err)
	t0 := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
	seg := &model.Segment{Start: &model.SignalLocation{Timestamp: t0}}
	reqs := []*model.SegmentSignalRequest{{Name: "speed", Agg: model.FloatAggregationAvg}}

	_, err = r.segmentSummary(context.Background(), "did:x", seg, t0.Add(time.Hour), reqs, nil, nil, nil)
	var gqlErr *gqlerror.Error
	require.ErrorAs(t, err, &gqlErr)
	require.Equal(t, errorhandler.CodeBadRequest, gqlErr.Extensions["code"])
	require.Contains(t, gqlErr.Message, duck.NarrowQueryHint)
}
