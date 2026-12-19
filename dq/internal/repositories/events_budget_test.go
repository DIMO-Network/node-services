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
	"github.com/DIMO-Network/node-services/dq/internal/opbudget"
	"github.com/DIMO-Network/node-services/dq/internal/repositories"
	"github.com/stretchr/testify/require"
)

// eventsFake answers GetEvents with n events; anything else panics through
// the nil embedded QueryService.
type eventsFake struct {
	repositories.QueryService
	n int
}

func (f eventsFake) GetEvents(context.Context, string, time.Time, time.Time, *model.EventFilter, int) ([]*vss.Event, error) {
	out := make([]*vss.Event, f.n)
	for i := range out {
		out[i] = &vss.Event{Source: "src", Data: vss.EventData{Name: "harshBraking", Timestamp: sizeT0.Add(time.Duration(i) * time.Second)}}
	}
	return out, nil
}

const eventsSubject = "did:erc721:137:0xbA5738a18d83D41847dfFbDC6101d37C69c9B0cF:1"

func getEvents(ctx context.Context, repo *repositories.Repository) ([]*model.Event, error) {
	return repo.GetEvents(ctx, eventsSubject, sizeT0, sizeT0.Add(time.Hour), nil, nil)
}

// Outside a GraphQL field every Event field counts as selected: 5 cells a
// row. Two calls under one operation budget share the cell cap; without a
// budget the cap holds per call.
func TestGetEvents_CellsDrawOnOperationBudget(t *testing.T) {
	repo, err := repositories.NewRepository(eventsFake{n: 20}, repositories.WithMaxSignalDataPoints(150))
	require.NoError(t, err)

	ctx := opbudget.With(context.Background())
	out, err := getEvents(ctx, repo)
	require.NoError(t, err, "20 rows × 5 fields = 100 cells fit 150")
	require.Len(t, out, 20)

	out, err = getEvents(ctx, repo)
	require.Nil(t, out)
	gqlErr := requireBadRequest(t, err)
	require.Contains(t, gqlErr.Message, "more than 150 cells")

	for range 3 {
		_, err = getEvents(context.Background(), repo)
		require.NoError(t, err, "no operation budget: the cap holds per call")
	}
}

// eventsServer is dq's real schema over repo, every auth directive passing,
// with one opbudget per operation as dq's server installs it.
func eventsServer(t *testing.T, repo *repositories.Repository) http.Handler {
	t.Helper()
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
	srv.AroundOperations(func(ctx context.Context, next graphql.OperationHandler) graphql.ResponseHandler {
		return next(opbudget.With(ctx))
	})
	return srv
}

func postQuery(t *testing.T, h http.Handler, q string) string {
	t.Helper()
	body, err := json.Marshal(map[string]string{"query": q})
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "/query", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	return rec.Body.String()
}

func eventsRoot(alias, selection string) string {
	return fmt.Sprintf(`%s: events(subject: %q, from: "2026-12-17T00:00:00Z", to: "2026-12-18T00:00:00Z") { %s }`, alias, eventsSubject, selection)
}

// Aliased events roots draw on one cell budget per operation: each root of
// 100 rows × 1 field fits a 150-cell cap, two together do not. The cells are
// rows × selected fields, so one root selecting two fields is over too.
func TestEventsAliasesShareCellBudget(t *testing.T) {
	repo, err := repositories.NewRepository(eventsFake{n: 100}, repositories.WithMaxSignalDataPoints(150))
	require.NoError(t, err)
	h := eventsServer(t, repo)

	body := postQuery(t, h, `{ `+eventsRoot("a", "timestamp")+` }`)
	require.NotContains(t, body, `"errors"`)

	// A fresh operation gets a fresh budget.
	require.NotContains(t, postQuery(t, h, `{ `+eventsRoot("a", "timestamp")+` }`), `"errors"`)

	body = postQuery(t, h, `{ `+eventsRoot("a", "timestamp")+` `+eventsRoot("b", "timestamp")+` }`)
	require.Contains(t, body, "more than 150 cells")
	require.Contains(t, body, "BAD_REQUEST")

	body = postQuery(t, h, `{ `+eventsRoot("a", "timestamp name")+` }`)
	require.Contains(t, body, "more than 150 cells")
	require.Contains(t, body, "BAD_REQUEST")
}
