package repositories_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/99designs/gqlgen/graphql"
	"github.com/99designs/gqlgen/graphql/handler"
	"github.com/99designs/gqlgen/graphql/handler/transport"
	"github.com/DIMO-Network/model-garage/pkg/vss"
	"github.com/DIMO-Network/node-services/dq/internal/graph"
	"github.com/DIMO-Network/node-services/dq/internal/graph/model"
	"github.com/DIMO-Network/node-services/dq/internal/repositories"
	"github.com/DIMO-Network/node-services/dq/internal/service/duck"
	"github.com/DIMO-Network/node-services/dq/internal/service/qtypes"
	"github.com/DIMO-Network/server-garage/pkg/gql/errorhandler"
	"github.com/stretchr/testify/require"
	"github.com/vektah/gqlparser/v2/gqlerror"
)

var sizeT0 = time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)

// aggFake answers GetAggregatedSignals with fn; anything else panics through
// the nil embedded QueryService.
type aggFake struct {
	repositories.QueryService
	fn func(*model.AggregatedSignalArgs) ([]*qtypes.AggSignal, error)
}

func (f aggFake) GetAggregatedSignals(_ context.Context, _ string, a *model.AggregatedSignalArgs) ([]*qtypes.AggSignal, error) {
	return f.fn(a)
}

func floatAliases(n int) []model.FloatSignalArgs {
	out := make([]model.FloatSignalArgs, n)
	for i := range out {
		out[i] = model.FloatSignalArgs{Name: vss.FieldSpeed, Agg: model.FloatAggregationAvg, Alias: fmt.Sprintf("speed%d", i)}
	}
	return out
}

func minuteArgs(buckets int, floats []model.FloatSignalArgs) *model.AggregatedSignalArgs {
	return &model.AggregatedSignalArgs{
		SignalArgs: model.SignalArgs{Subject: "did:erc721:137:0xbA5738a18d83D41847dfFbDC6101d37C69c9B0cF:1"},
		FromTS:     sizeT0,
		ToTS:       sizeT0.Add(time.Duration(buckets) * time.Minute),
		Interval:   time.Minute.Microseconds(),
		FloatArgs:  floats,
	}
}

// oneRowPerBucket is a float row for index 0 in each of buckets minutes.
func oneRowPerBucket(buckets int) []*qtypes.AggSignal {
	out := make([]*qtypes.AggSignal, buckets)
	for i := range out {
		out[i] = &qtypes.AggSignal{SignalType: qtypes.FloatType, SignalIndex: 0, Timestamp: sizeT0.Add(time.Duration(i) * time.Minute), ValueNumber: 1}
	}
	return out
}

func requireBadRequest(t *testing.T, err error) *gqlerror.Error {
	t.Helper()
	var gqlErr *gqlerror.Error
	require.ErrorAs(t, err, &gqlErr)
	require.Equal(t, errorhandler.CodeBadRequest, gqlErr.Extensions["code"])
	return gqlErr
}

// A query over the data point cap reaches the caller as a coded bad request
// that says how to narrow it, not as a masked internal error.
func TestGetSignal_TooManyDataPointsIsBadRequest(t *testing.T) {
	fake := aggFake{fn: func(*model.AggregatedSignalArgs) ([]*qtypes.AggSignal, error) {
		return nil, fmt.Errorf("wrapped: %w", &duck.TooManyDataPointsError{Limit: 5})
	}}
	repo, err := repositories.NewRepository(fake)
	require.NoError(t, err)

	result, err := repo.GetSignal(context.Background(), minuteArgs(10, floatAliases(1)))
	require.Nil(t, result)
	gqlErr := requireBadRequest(t, err)
	require.Contains(t, gqlErr.Message, "more than 5 data points")
	require.Contains(t, gqlErr.Message, duck.NarrowQueryHint)
}

// Every bucket carries every requested field, nulls included, so 100
// requested signals with one value per bucket write megabytes from a few
// thousand rows: far under the data point cap, over the size cap.
func TestGetSignal_SparseWideQueryHitsSizeCap(t *testing.T) {
	const buckets = 2000
	fake := aggFake{fn: func(*model.AggregatedSignalArgs) ([]*qtypes.AggSignal, error) {
		return oneRowPerBucket(buckets), nil
	}}
	repo, err := repositories.NewRepository(fake, repositories.WithMaxSignalResponseBytes(1_000_000))
	require.NoError(t, err)

	result, err := repo.GetSignal(context.Background(), minuteArgs(buckets, floatAliases(100)))
	require.Nil(t, result)
	gqlErr := requireBadRequest(t, err)
	require.Contains(t, gqlErr.Message, "query response would be over 1 MB of JSON: "+duck.NarrowQueryHint)
}

func TestGetSignal_UnderSizeCapPasses(t *testing.T) {
	const buckets = 10
	fake := aggFake{fn: func(*model.AggregatedSignalArgs) ([]*qtypes.AggSignal, error) {
		return oneRowPerBucket(buckets), nil
	}}
	repo, err := repositories.NewRepository(fake)
	require.NoError(t, err)

	result, err := repo.GetSignal(context.Background(), minuteArgs(buckets, floatAliases(3)))
	require.NoError(t, err)
	require.Len(t, result, buckets)
}

// sizeFake returns one row per bucket for each of the first dense float args,
// every string arg and every location arg.
func sizeFake(buckets, dense int) aggFake {
	return aggFake{fn: func(a *model.AggregatedSignalArgs) ([]*qtypes.AggSignal, error) {
		var out []*qtypes.AggSignal
		for b := range buckets {
			ts := sizeT0.Add(time.Duration(b) * time.Minute)
			for i := range a.FloatArgs[:min(dense, len(a.FloatArgs))] {
				out = append(out, &qtypes.AggSignal{SignalType: qtypes.FloatType, SignalIndex: uint16(i), Timestamp: ts, ValueNumber: float64(b*7+i) / 3})
			}
			for i := range a.StringArgs {
				out = append(out, &qtypes.AggSignal{SignalType: qtypes.StringType, SignalIndex: uint16(i), Timestamp: ts, ValueString: "COMBUSTION"})
			}
			for i := range a.LocationArgs {
				out = append(out, &qtypes.AggSignal{SignalType: qtypes.LocType, SignalIndex: uint16(i), Timestamp: ts,
					ValueLocation: vss.Location{Latitude: 42.331 + float64(b)/1e5, Longitude: -83.046 - float64(b)/1e5, HDOP: 1.25, Heading: 270}})
			}
		}
		return out, nil
	}}
}

// signalsServer is dq's real schema over repo with every auth directive
// passing, so the response is exactly what gqlgen writes for the rows.
func signalsServer(t *testing.T, fake aggFake, maxBytes int) http.Handler {
	t.Helper()
	repo, err := repositories.NewRepository(fake, repositories.WithMaxSignalResponseBytes(maxBytes))
	require.NoError(t, err)
	pass := func(ctx context.Context, _ any, next graphql.Resolver) (any, error) { return next(ctx) }
	passPrivs := func(ctx context.Context, _ any, next graphql.Resolver, _ []string) (any, error) { return next(ctx) }
	cfg := graph.Config{Resolvers: &graph.Resolver{SignalRepo: repo}}
	cfg.Directives.RequiresVehicleToken = pass
	cfg.Directives.RequiresAllOfPrivileges = passPrivs
	cfg.Directives.RequiresOneOfPrivilege = passPrivs
	cfg.Directives.IsSignal = pass
	cfg.Directives.HasAggregation = pass
	srv := handler.New(graph.NewExecutableSchema(cfg))
	srv.AddTransport(transport.POST{})
	return srv
}

func postSignals(t *testing.T, h http.Handler, selection string) (int, string) {
	t.Helper()
	q := `{ signals(subject: "did:erc721:137:0xbA5738a18d83D41847dfFbDC6101d37C69c9B0cF:1", interval: "1m", from: "2026-12-17T00:00:00Z", to: "2026-12-18T00:00:00Z") { timestamp ` + selection + ` } }`
	body, err := json.Marshal(map[string]string{"query": q})
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "/query", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	return rec.Body.Len(), rec.Body.String()
}

// The size estimate must track what gqlgen really writes: a limit 1% above
// the real size serves the query and a limit 1% below refuses it, so the
// estimate is within 1% of the JSON. Covers dense and mostly-null floats,
// aliases, strings and locations.
func TestSignalSizeEstimateMatchesJSON(t *testing.T) {
	floats := []string{"speed", "powertrainTransmissionTravelledDistance", "exteriorAirTemperature", "lowVoltageBatteryCurrentVoltage", "obdEngineLoad", "powertrainFuelSystemRelativeLevel"}
	var floatSel strings.Builder
	for _, f := range floats {
		fmt.Fprintf(&floatSel, "%s(agg: AVG) ", f)
	}
	tests := []struct {
		name      string
		selection string
		dense     int
	}{
		{"dense floats", floatSel.String(), len(floats)},
		{"mostly null floats", floatSel.String(), 1},
		{"floats with aliases", "a: speed(agg: MAX) b: speed(agg: MIN) " + floatSel.String(), 8},
		{"string and location", `powertrainType(agg: TOP) currentLocationCoordinates(agg: AVG) { latitude longitude hdop }`, 0},
		{"mixed", `powertrainType(agg: TOP) currentLocationCoordinates(agg: AVG) { latitude longitude hdop } ` + floatSel.String(), 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake := sizeFake(300, tt.dense)
			size, body := postSignals(t, signalsServer(t, fake, 1<<30), tt.selection)
			require.NotContains(t, body, `"errors"`)

			_, body = postSignals(t, signalsServer(t, fake, size*101/100), tt.selection)
			require.NotContains(t, body, `"errors"`, "limit 1%% above the real size %d must pass", size)

			_, body = postSignals(t, signalsServer(t, fake, size*99/100), tt.selection)
			require.Contains(t, body, duck.NarrowQueryHint, "limit 1%% below the real size %d must refuse", size)
			require.Contains(t, body, "BAD_REQUEST")
		})
	}
}
