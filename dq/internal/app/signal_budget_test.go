package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/dq/internal/config"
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
	return signalsSchema(t, budgetFake{buckets: 200}, repositories.WithMaxSignalResponseBytes(15_000))
}

// signalsSchema is dq's real schema, every auth directive passing, over a
// repository on fake.
func signalsSchema(t *testing.T, fake repositories.QueryService, opts ...repositories.Option) *graph.Config {
	t.Helper()
	repo, err := repositories.NewRepository(fake, opts...)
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

	for name, run := range budgetRunners(t, budgetSchema) {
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

// budgetRunners runs a query on /query and on the MCP executor, each over
// its own schema from schema.
func budgetRunners(t *testing.T, schema func(*testing.T) *graph.Config) map[string]func(string) string {
	t.Helper()
	srv := newServer(graph.NewExecutableSchema(*schema(t)))
	post := func(q string) string {
		body, err := json.Marshal(map[string]string{"query": q})
		require.NoError(t, err)
		req := httptest.NewRequest(http.MethodPost, "/query", strings.NewReader(string(body)))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec.Body.String()
	}
	mcp := newMCPExecutor(graph.NewExecutableSchema(*schema(t)))
	exec := func(q string) string {
		out, err := mcp.Execute(context.Background(), q, nil)
		require.NoError(t, err)
		return string(out)
	}
	return map[string]func(string) string{"http": post, "mcp": exec}
}

// shortAliases is n speed selections under two- and three-letter aliases.
func shortAliases(n int) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, "s%d: speed(agg: AVG) ", i)
	}
	return b.String()
}

// A wide, mostly-null selection costs about 10 bytes of JSON per null field
// but about 1.5 KB of gqlgen heap, so the response size cap alone would let
// one request build a million cells. At the default caps, 98 short aliases
// (complexity 100) over 3,100 buckets with one value each is about 3 MB of
// JSON, well under 10 MB, and 303,800 cells, over the 300k data point cap: it
// is refused with the data point bad request.
func TestSignalsNullHeavyShortAliasesHitCellCap(t *testing.T) {
	const aliases, buckets = 98, 3100
	schema := func(t *testing.T) *graph.Config {
		t.Helper()
		return signalsSchema(t, budgetFake{buckets: buckets})
	}
	root := `signals(subject: "did:x", interval: "1m", from: "2026-12-17T00:00:00Z", to: "2026-12-20T00:00:00Z") { timestamp ` + shortAliases(aliases) + `}`
	for name, run := range budgetRunners(t, schema) {
		t.Run(name, func(t *testing.T) {
			body := run(`{ ` + root + ` }`)
			require.Contains(t, body, fmt.Sprintf("more than %d data points", config.DefaultMaxSignalDataPoints))
			require.Contains(t, body, "BAD_REQUEST")
			require.NotContains(t, body, "complexity")
		})
	}
}

// Two aliased signals roots whose cells each fit the data point cap share
// one budget per operation, so together they are refused.
func TestSignalsCellBudgetIsPerOperation(t *testing.T) {
	const limit = 300 // one root is 200 buckets × 1 signal = 200 cells
	schema := func(t *testing.T) *graph.Config {
		t.Helper()
		return signalsSchema(t, budgetFake{buckets: 200}, repositories.WithMaxSignalDataPoints(limit))
	}
	for name, run := range budgetRunners(t, schema) {
		t.Run(name, func(t *testing.T) {
			require.NotContains(t, run(`{ a: `+budgetRoot+` }`), `"errors"`)

			body := run(`{ a: ` + budgetRoot + ` b: ` + budgetRoot + ` }`)
			require.Contains(t, body, fmt.Sprintf("more than %d data points", limit))
			require.Contains(t, body, "BAD_REQUEST")
		})
	}
}
