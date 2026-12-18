package app

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/dq/internal/graph"
	"github.com/DIMO-Network/node-services/dq/internal/graph/model"
	"github.com/DIMO-Network/node-services/dq/internal/repositories"
	"github.com/DIMO-Network/node-services/dq/internal/service/qtypes"
	"github.com/stretchr/testify/require"
)

// budgetFake answers every signals query with one speed row per minute.
type budgetFake struct {
	repositories.QueryService
	buckets int
}

func (f budgetFake) GetAggregatedSignals(context.Context, string, *model.AggregatedSignalArgs) ([]*qtypes.AggSignal, error) {
	t0 := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
	out := make([]*qtypes.AggSignal, f.buckets)
	for i := range out {
		out[i] = &qtypes.AggSignal{SignalType: qtypes.FloatType, Timestamp: t0.Add(time.Duration(i) * time.Minute), ValueNumber: 12.5}
	}
	return out, nil
}

// budgetSchema is dq's real schema over a 200-bucket fake. One signals root
// of budgetRoot writes about 10 KB; the cap is 15 KB.
func budgetSchema(t *testing.T) *graph.Config {
	t.Helper()
	repo, err := repositories.NewRepository(budgetFake{buckets: 200}, repositories.WithMaxSignalResponseBytes(15_000))
	require.NoError(t, err)
	cfg := graph.Config{Resolvers: &graph.Resolver{SignalRepo: repo}}
	cfg.Directives.RequiresVehicleToken = noOp
	cfg.Directives.RequiresAllOfPrivileges = noOpPrivileges
	cfg.Directives.RequiresOneOfPrivilege = noOpPrivileges
	cfg.Directives.IsSignal = noOp
	cfg.Directives.HasAggregation = noOp
	return &cfg
}

const budgetRoot = `signals(subject: "did:x", interval: "1m", from: "2026-12-17T00:00:00Z", to: "2026-12-18T00:00:00Z") { timestamp speed(agg: AVG) }`

const overBudget = "query response would be over 0.015 MB of JSON"

// Two aliased signals roots that each fit the size cap share one budget per
// operation, so together they are refused; one alone passes. Holds on /query
// and on the MCP executor.
func TestSignalsBudgetIsPerOperation(t *testing.T) {
	one := `{ a: ` + budgetRoot + ` }`
	two := `{ a: ` + budgetRoot + ` b: ` + budgetRoot + ` }`

	srv := newServer(graph.NewExecutableSchema(*budgetSchema(t)))
	post := func(q string) string {
		body, err := json.Marshal(map[string]string{"query": q})
		require.NoError(t, err)
		req := httptest.NewRequest(http.MethodPost, "/query", strings.NewReader(string(body)))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec.Body.String()
	}
	mcp := newMCPExecutor(graph.NewExecutableSchema(*budgetSchema(t)))
	exec := func(q string) string {
		out, err := mcp.Execute(context.Background(), q, nil)
		require.NoError(t, err)
		return string(out)
	}

	for name, run := range map[string]func(string) string{"http": post, "mcp": exec} {
		t.Run(name, func(t *testing.T) {
			body := run(one)
			require.NotContains(t, body, `"errors"`)
			require.Contains(t, body, `"speed":12.5`)

			// Each operation gets a fresh budget: the same query passes again.
			require.NotContains(t, run(one), `"errors"`)

			body = run(two)
			require.Contains(t, body, overBudget)
			require.Contains(t, body, "BAD_REQUEST")
		})
	}
}
