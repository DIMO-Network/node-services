package app

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"net/http"
	"net/http/httptest"

	"github.com/99designs/gqlgen/graphql"
	"github.com/DIMO-Network/node-services/dq/internal/auth"
	"github.com/DIMO-Network/node-services/dq/internal/graph"
	"github.com/DIMO-Network/server-garage/pkg/gql/errorhandler"
	"github.com/stretchr/testify/require"
)

// mcpTestSchema is dq's real schema with a vehicle-token directive that fails
// the way a broken resolver does: a raw error carrying internal detail.
func mcpTestSchema() graphql.ExecutableSchema {
	return mcpTestSchemaErr(errors.New("duckdb: open s3://secret-bucket/lake.ducklake: password=hunter2"))
}

// mcpTestSchemaErr fails every vehicle-token field with err.
func mcpTestSchemaErr(fail error) graphql.ExecutableSchema {
	cfg := graph.Config{Resolvers: &graph.Resolver{}}
	cfg.Directives.RequiresVehicleToken = func(context.Context, any, graphql.Resolver) (any, error) {
		return nil, fail
	}
	cfg.Directives.RequiresAllOfPrivileges = noOpPrivileges
	cfg.Directives.RequiresOneOfPrivilege = noOpPrivileges
	cfg.Directives.IsSignal = noOp
	cfg.Directives.HasAggregation = noOp
	return graph.NewExecutableSchema(cfg)
}

func noOpPrivileges[T any](ctx context.Context, _ any, next graphql.Resolver, _ T) (any, error) {
	return next(ctx)
}

// An MCP query over the complexity limit is refused before it runs.
func TestMCPExecutor_ComplexityLimit(t *testing.T) {
	var q strings.Builder
	q.WriteString("{")
	for i := range maxQueryComplexity {
		fmt.Fprintf(&q, ` a%d: signalsLatest(subject: "did:x") { lastSeen }`, i)
	}
	q.WriteString(" }")

	_, err := newMCPExecutor(mcpTestSchema()).Execute(context.Background(), q.String(), nil)
	require.ErrorContains(t, err, "exceeds the limit of 100")
}

// A raw resolver error reaches the MCP client as "internal server error",
// never with its text.
func TestMCPExecutor_MasksRawErrors(t *testing.T) {
	out, err := newMCPExecutor(mcpTestSchema()).Execute(context.Background(),
		`{ signalsLatest(subject: "did:x") { lastSeen } }`, nil)
	require.NoError(t, err)
	require.Contains(t, string(out), "internal server error")
	require.NotContains(t, string(out), "hunter2")
	require.NotContains(t, string(out), "secret-bucket")
}

// Errors dq means for the caller (coded gqlerrors) keep their message, and
// the HTTP server masks raw errors the same way.
func TestQueryPolicy_KeepsDeliberateErrors(t *testing.T) {
	ctx := context.Background()
	es := mcpTestSchemaErr(errorhandler.NewBadRequestError(ctx, errors.New("from date must be before to date")))
	out, err := newMCPExecutor(es).Execute(ctx, `{ signalsLatest(subject: "did:x") { lastSeen } }`, nil)
	require.NoError(t, err)
	require.Contains(t, string(out), "from date must be before to date")

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/query", strings.NewReader(`{"query":"{ signalsLatest(subject: \"did:x\") { lastSeen } }"}`))
	req.Header.Set("Content-Type", "application/json")
	newServer(mcpTestSchema()).ServeHTTP(rec, req)
	require.Contains(t, rec.Body.String(), "internal server error")
	require.NotContains(t, rec.Body.String(), "hunter2")
}

// Errors dq returns for the caller that are not gqlerrors: the directives'
// auth.UnauthorizedError keeps its message (coded UNAUTHORIZED); a gqlerror
// wrapped in more text loses the outer text.
func TestMaskRawErrors_PassThrough(t *testing.T) {
	ctx := context.Background()
	unauth := auth.UnauthorizedError{}
	out, err := newMCPExecutor(mcpTestSchemaErr(unauth)).Execute(ctx, `{ signalsLatest(subject: "did:x") { lastSeen } }`, nil)
	require.NoError(t, err)
	require.Contains(t, string(out), `"message":"unauthorized"`)
	require.Contains(t, string(out), errorhandler.CodeUnauthorized)

	inner := errorhandler.NewBadRequestError(ctx, errors.New("bad interval"))
	out, err = newMCPExecutor(mcpTestSchemaErr(fmt.Errorf("db at 10.0.0.5 said: %w", inner))).Execute(ctx, `{ signalsLatest(subject: "did:x") { lastSeen } }`, nil)
	require.NoError(t, err)
	require.Contains(t, string(out), "bad interval")
	require.NotContains(t, string(out), "10.0.0.5")
}
