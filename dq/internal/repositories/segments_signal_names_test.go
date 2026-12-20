package repositories

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DIMO-Network/model-garage/pkg/vss"
	"github.com/DIMO-Network/node-services/dq/internal/graph/model"
	"github.com/stretchr/testify/require"
)

// countingSegmentsFake counts detection queries, so a test can tell that a rejected request never reached the backend.
type countingSegmentsFake struct {
	dailyFake
	detections int32
}

func (f *countingSegmentsFake) GetSegments(context.Context, string, time.Time, time.Time, model.DetectionMechanism, *model.SegmentConfig) ([]*model.Segment, error) {
	atomic.AddInt32(&f.detections, 1)
	return nil, nil
}

func TestCheckSegmentSignalRequests(t *testing.T) {
	r, err := NewRepository(&dailyFake{})
	require.NoError(t, err)

	speed := &model.SegmentSignalRequest{Name: vss.FieldSpeed, Agg: model.FloatAggregationMax}
	unknown := &model.SegmentSignalRequest{Name: "notASignal", Agg: model.FloatAggregationAvg}
	injection := &model.SegmentSignalRequest{Name: `x\') UNION SELECT 1 --`, Agg: model.FloatAggregationAvg}

	require.NoError(t, r.checkSegmentSignalRequests(nil))
	require.NoError(t, r.checkSegmentSignalRequests([]*model.SegmentSignalRequest{speed, nil}))
	require.NoError(t, r.checkSegmentSignalRequests(baseSignalSet), "the default signal set must pass")
	for _, set := range mechanismSignalSets {
		require.NoError(t, r.checkSegmentSignalRequests(set), "every mechanism's default set must pass")
	}
	require.EqualError(t, r.checkSegmentSignalRequests([]*model.SegmentSignalRequest{speed, unknown}),
		`unknown signal "notASignal" in signalRequests`)
	require.EqualError(t, r.checkSegmentSignalRequests([]*model.SegmentSignalRequest{injection}),
		`unknown signal "x\\') UNION SELECT 1 --" in signalRequests`)
}

func TestGetSegmentsRejectsUnknownSignalBeforeQuerying(t *testing.T) {
	fake := &countingSegmentsFake{}
	r, err := NewRepository(fake)
	require.NoError(t, err)

	now := time.Now().UTC()
	reqs := []*model.SegmentSignalRequest{{Name: "notASignal", Agg: model.FloatAggregationAvg}}
	_, err = r.GetSegments(context.Background(), "did:erc721:137:0xabc:1", now.Add(-time.Hour), now,
		model.DetectionMechanismIgnitionDetection, nil, reqs, nil, nil, nil)
	require.ErrorContains(t, err, `unknown signal "notASignal" in signalRequests`)
	require.Zero(t, atomic.LoadInt32(&fake.detections), "an unknown signal must be refused before detection runs")

	reqs = []*model.SegmentSignalRequest{{Name: vss.FieldSpeed, Agg: model.FloatAggregationAvg}}
	_, err = r.GetSegments(context.Background(), "did:erc721:137:0xabc:1", now.Add(-time.Hour), now,
		model.DetectionMechanismIgnitionDetection, nil, reqs, nil, nil, nil)
	require.NoError(t, err)
}

func TestGetDailyActivityRejectsUnknownSignal(t *testing.T) {
	fake := &countingSegmentsFake{}
	r, err := NewRepository(fake)
	require.NoError(t, err)

	now := time.Now().UTC()
	reqs := []*model.SegmentSignalRequest{{Name: "notASignal", Agg: model.FloatAggregationAvg}}
	_, err = r.GetDailyActivity(context.Background(), "did:erc721:137:0xabc:1", now.AddDate(0, 0, -3), now,
		model.DetectionMechanismIgnitionDetection, nil, reqs, nil, nil)
	require.ErrorContains(t, err, `unknown signal "notASignal" in signalRequests`)
	require.Zero(t, atomic.LoadInt32(&fake.detections), "an unknown signal must be refused before detection runs")
}
