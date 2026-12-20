package app

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DIMO-Network/cloudevent"
	"github.com/DIMO-Network/node-services/dauth/pkg/tokenclaims"
	"github.com/DIMO-Network/node-services/dq/internal/graph"
	"github.com/DIMO-Network/node-services/dq/internal/opbudget"
	"github.com/DIMO-Network/node-services/dq/internal/service/duck"
	"github.com/DIMO-Network/node-services/dq/pkg/eventrepo"
	"github.com/DIMO-Network/node-services/dq/pkg/grpc"
	"github.com/stretchr/testify/require"
)

const payloadSubject = "did:erc721:137:0xbA5738a18d83D41847dfFbDC6101d37C69c9B0cF:1"

// payloadFake is an eventrepo.EventService whose every index resolves to an
// inline payload of size bytes. Like duck.LakeEventService it charges each
// payload to the operation budget in ctx, when there is one, and refuses
// to resolve more once the operation has passed limit.
type payloadFake struct {
	size   int
	limit  int64
	served atomic.Int64
}

var _ eventrepo.EventService = (*payloadFake)(nil)

func (f *payloadFake) index(i int) cloudevent.CloudEvent[eventrepo.ObjectInfo] {
	return cloudevent.CloudEvent[eventrepo.ObjectInfo]{CloudEventHeader: cloudevent.CloudEventHeader{
		SpecVersion: cloudevent.SpecVersion, Type: "dimo.status", Subject: payloadSubject,
		Source: "src", ID: fmt.Sprintf("ev-%d", i), Time: time.Date(2026, 12, 17, 0, 0, i, 0, time.UTC),
	}}
}

func (f *payloadFake) resolve(ctx context.Context, idx cloudevent.CloudEvent[eventrepo.ObjectInfo]) (cloudevent.RawEvent, error) {
	b := opbudget.From(ctx)
	if b != nil && b.PayloadBytes() > f.limit {
		return cloudevent.RawEvent{}, duck.ErrOperationPayloadBudgetExceeded
	}
	data := `"` + strings.Repeat("x", f.size-2) + `"`
	f.served.Add(int64(len(data)))
	if b != nil && b.AddPayloadBytes(int64(len(data))) > f.limit {
		return cloudevent.RawEvent{}, duck.ErrOperationPayloadBudgetExceeded
	}
	return cloudevent.RawEvent{CloudEventHeader: idx.CloudEventHeader, Data: json.RawMessage(data)}, nil
}

func (f *payloadFake) GetLatestIndex(context.Context, *grpc.SearchOptions) (cloudevent.CloudEvent[eventrepo.ObjectInfo], error) {
	return f.index(0), nil
}

func (f *payloadFake) GetLatestIndexAdvanced(context.Context, *grpc.AdvancedSearchOptions) (cloudevent.CloudEvent[eventrepo.ObjectInfo], error) {
	return f.index(0), nil
}

func (f *payloadFake) ListIndexes(ctx context.Context, limit int, _ *grpc.SearchOptions) ([]cloudevent.CloudEvent[eventrepo.ObjectInfo], error) {
	return f.ListIndexesAdvanced(ctx, limit, nil)
}

func (f *payloadFake) ListIndexesAdvanced(_ context.Context, limit int, _ *grpc.AdvancedSearchOptions) ([]cloudevent.CloudEvent[eventrepo.ObjectInfo], error) {
	out := make([]cloudevent.CloudEvent[eventrepo.ObjectInfo], limit)
	for i := range out {
		out[i] = f.index(i)
	}
	return out, nil
}

func (f *payloadFake) GetCloudEventTypeSummariesAdvanced(context.Context, *grpc.AdvancedSearchOptions) ([]eventrepo.CloudEventTypeSummary, error) {
	return nil, sql.ErrNoRows
}

func (f *payloadFake) GetCloudEventFromIndex(ctx context.Context, idx *cloudevent.CloudEvent[eventrepo.ObjectInfo]) (cloudevent.RawEvent, error) {
	return f.resolve(ctx, *idx)
}

func (f *payloadFake) ListCloudEventsFromIndexes(ctx context.Context, idxs []cloudevent.CloudEvent[eventrepo.ObjectInfo]) ([]cloudevent.RawEvent, error) {
	out := make([]cloudevent.RawEvent, len(idxs))
	for i := range idxs {
		ev, err := f.resolve(ctx, idxs[i])
		if err != nil {
			return nil, err
		}
		out[i] = ev
	}
	return out, nil
}

func (f *payloadFake) PresignBlobURL(context.Context, string) (string, error) { return "", nil }
func (f *payloadFake) BlobsMaybeSealed() bool                                 { return false }

// payloadRunners runs a query on /query and on the MCP executor, as a caller
// holding raw:read on payloadSubject, over a fresh payloadFake each.
func payloadRunners(t *testing.T, newFake func() *payloadFake) map[string]func(string) string {
	t.Helper()
	tok := &tokenclaims.Token{Grants: []tokenclaims.Grant{{Subject: payloadSubject, Abilities: []string{tokenclaims.AbilityRawRead}}}}
	withClaims := func(ctx context.Context) context.Context {
		return context.WithValue(ctx, graph.ClaimsContextKey{}, tok)
	}
	schema := func() graph.Config {
		cfg := graph.Config{Resolvers: &graph.Resolver{EventService: newFake()}}
		cfg.Directives.RequiresVehicleToken = noOp
		cfg.Directives.RequiresAllOfPrivileges = noOpPrivileges
		cfg.Directives.RequiresOneOfPrivilege = noOpPrivileges
		cfg.Directives.IsSignal = noOp
		cfg.Directives.HasAggregation = noOp
		return cfg
	}
	srv := newServer(graph.NewExecutableSchema(schema()))
	post := func(q string) string {
		body, err := json.Marshal(map[string]string{"query": q})
		require.NoError(t, err)
		req := httptest.NewRequest(http.MethodPost, "/query", strings.NewReader(string(body)))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req.WithContext(withClaims(req.Context())))
		return rec.Body.String()
	}
	mcp := newMCPExecutor(graph.NewExecutableSchema(schema()))
	exec := func(q string) string {
		out, err := mcp.Execute(withClaims(context.Background()), q, nil)
		require.NoError(t, err)
		return string(out)
	}
	return map[string]func(string) string{"http": post, "mcp": exec}
}

func cloudEventsRoot(alias string) string {
	return fmt.Sprintf(`%s: cloudEvents(subject: %q, limit: 10) { data }`, alias, payloadSubject)
}

// Three aliased cloudEvents roots, each 1,000 bytes of payload and well
// under the per-call cap, pass a 2,500-byte operation cap together. The
// caller gets a coded BAD_REQUEST, not a masked internal error. One root
// alone passes, and every operation starts with a fresh budget.
func TestCloudEventsPayloadBudgetIsPerOperation(t *testing.T) {
	newFake := func() *payloadFake { return &payloadFake{size: 100, limit: 2500} }
	one := `{ ` + cloudEventsRoot("a") + ` }`
	three := `{ ` + cloudEventsRoot("a") + ` ` + cloudEventsRoot("b") + ` ` + cloudEventsRoot("c") + ` }`

	for name, run := range payloadRunners(t, newFake) {
		t.Run(name, func(t *testing.T) {
			body := run(one)
			require.NotContains(t, body, `"errors"`)
			require.Contains(t, body, `"data":"xxx`)
			require.NotContains(t, run(one), `"errors"`)

			body = run(three)
			require.Contains(t, body, "BAD_REQUEST")
			require.Contains(t, body, duck.ErrOperationPayloadBudgetExceeded.Error())
			require.NotContains(t, body, "internal server error")
		})
	}
}

// latestCloudEvent draws on the same budget.
func TestLatestCloudEventPayloadBudgetIsPerOperation(t *testing.T) {
	newFake := func() *payloadFake { return &payloadFake{size: 100, limit: 250} }
	root := func(alias string) string {
		return fmt.Sprintf(`%s: latestCloudEvent(subject: %q) { data }`, alias, payloadSubject)
	}
	for name, run := range payloadRunners(t, newFake) {
		t.Run(name, func(t *testing.T) {
			require.NotContains(t, run(`{ `+root("a")+` `+root("b")+` }`), `"errors"`)

			body := run(`{ ` + root("a") + ` ` + root("b") + ` ` + root("c") + ` }`)
			require.Contains(t, body, "BAD_REQUEST")
			require.Contains(t, body, duck.ErrOperationPayloadBudgetExceeded.Error())
			require.NotContains(t, body, "internal server error")
		})
	}
}

// The per-call cap reaches a GraphQL caller as a coded bad request too.
func TestCloudEventsPerCallPayloadCapIsBadRequest(t *testing.T) {
	es := &perCallCapFake{payloadFake{size: 100, limit: 1 << 30}}
	cfg := graph.Config{Resolvers: &graph.Resolver{EventService: es}}
	tok := &tokenclaims.Token{Grants: []tokenclaims.Grant{{Subject: payloadSubject, Abilities: []string{tokenclaims.AbilityRawRead}}}}
	out, err := newMCPExecutor(graph.NewExecutableSchema(cfg)).Execute(
		context.WithValue(context.Background(), graph.ClaimsContextKey{}, tok), `{ `+cloudEventsRoot("a")+` }`, nil)
	require.NoError(t, err)
	require.Contains(t, string(out), "BAD_REQUEST")
	require.Contains(t, string(out), duck.ErrPayloadBudgetExceeded.Error())
}

type perCallCapFake struct{ payloadFake }

func (*perCallCapFake) ListCloudEventsFromIndexes(context.Context, []cloudevent.CloudEvent[eventrepo.ObjectInfo]) ([]cloudevent.RawEvent, error) {
	return nil, fmt.Errorf("wrapped: %w", duck.ErrPayloadBudgetExceeded)
}
