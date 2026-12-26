package app

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/99designs/gqlgen/graphql"
	"github.com/DIMO-Network/node-services/dauth/pkg/tokenclaims"
	"github.com/DIMO-Network/node-services/dq/internal/auth"
	"github.com/DIMO-Network/node-services/dq/internal/config"
	"github.com/DIMO-Network/node-services/dq/internal/graph"
	"github.com/DIMO-Network/node-services/dq/internal/taggrant"
	"github.com/DIMO-Network/node-services/dq/internal/taggrant/taggranttest"
	"github.com/DIMO-Network/server-garage/pkg/mcpserver"
	"github.com/golang-jwt/jwt/v5"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const tagCar = "did:dimo:car1"

// realSchema is dq's schema with the directives production runs.
func realSchema() graphql.ExecutableSchema {
	checker := &auth.Checker{}
	cfg := graph.Config{Resolvers: &graph.Resolver{}}
	cfg.Directives.RequiresVehicleToken = checker.VehicleTokenCheck
	cfg.Directives.RequiresAllOfPrivileges = checker.AllOfPrivilegeCheck
	cfg.Directives.RequiresOneOfPrivilege = checker.OneOfPrivilegeCheck
	cfg.Directives.IsSignal = noOp
	cfg.Directives.HasAggregation = noOp
	return graph.NewExecutableSchema(cfg)
}

// tagRequestCtx is a request as the auth chain leaves it: a token holding one
// tag grant under both claim keys, and the resolver installed for the request.
func tagRequestCtx(host *taggranttest.Host) context.Context {
	claim := &auth.DQClaim{Token: tokenclaims.Token{
		RegisteredClaims: jwt.RegisteredClaims{Subject: "did:web:driver.example"},
		Grants:           []tokenclaims.Grant{taggranttest.TagGrant(tokenclaims.AbilityTelemetryRead)},
	}}
	ctx := context.WithValue(context.Background(), auth.DQClaimContextKey{}, claim)
	ctx = context.WithValue(ctx, graph.ClaimsContextKey{}, &claim.Token)
	if host != nil {
		ctx = taggranttest.With(ctx, host)
	}
	return ctx
}

// mcpTool returns the generated definition of an MCP tool.
func mcpTool(t *testing.T, name string) mcpserver.ToolDefinition {
	t.Helper()
	for _, tool := range graph.MCPTools {
		if tool.Name == name {
			return tool
		}
	}
	t.Fatalf("no MCP tool %s", name)
	return mcpserver.ToolDefinition{}
}

// The MCP tool for a tag's vehicles runs its generated query on the real
// schema, under the policy /mcp applies, and returns the page.
func TestMCPListTagVehicles(t *testing.T) {
	tool := mcpTool(t, "dq_list_tag_vehicles")
	host := &taggranttest.Host{}
	start := mustTime("2026-01-02T00:00:00Z")
	end := mustTime("2026-06-01T00:00:00Z")
	host.SetPage(&taggrant.TagPage{
		Tag: taggranttest.Tag, Delegation: taggranttest.Delegation, Next: tagCar,
		Vehicles: []taggrant.Coverage{{Vehicle: tagCar, Historical: map[string]tokenclaims.Windows{
			tokenclaims.AbilityTelemetryRead:   {{Start: &start, End: &end}},
			tokenclaims.AbilityLocationPrecise: {{Start: &start}},
		}}},
	})

	out, err := newMCPExecutor(realSchema()).Execute(tagRequestCtx(host), tool.Query, map[string]any{"tag": taggranttest.Tag, "limit": 5})
	require.NoError(t, err)
	var resp struct {
		Data struct {
			TagVehicles struct {
				Tag      string
				Next     *string
				Vehicles []struct {
					Subject   string
					Abilities []struct {
						Ability string
						Windows []struct{ From, To *string }
					}
				}
			}
		}
		Errors []any
	}
	require.NoError(t, json.Unmarshal(out, &resp), string(out))
	require.Empty(t, resp.Errors, string(out))
	page := resp.Data.TagVehicles
	assert.Equal(t, taggranttest.Tag, page.Tag)
	require.NotNil(t, page.Next)
	assert.Equal(t, tagCar, *page.Next)
	require.Len(t, page.Vehicles, 1)
	assert.Equal(t, tagCar, page.Vehicles[0].Subject)
	require.Len(t, page.Vehicles[0].Abilities, 1, "only the abilities the tag grant lists")
	ability := page.Vehicles[0].Abilities[0]
	assert.Equal(t, tokenclaims.AbilityTelemetryRead, ability.Ability)
	require.Len(t, ability.Windows, 1)
	require.NotNil(t, ability.Windows[0].From)
	require.NotNil(t, ability.Windows[0].To)
	assert.Equal(t, "2026-01-02T00:00:00Z", *ability.Windows[0].From)
	assert.Equal(t, "2026-06-01T00:00:00Z", *ability.Windows[0].To)
	require.Len(t, host.TagAsked(), 1)
	assert.Equal(t, 5, host.TagAsked()[0].Limit)

	t.Run("a token without the tag grant is unauthorized", func(t *testing.T) {
		out, err := newMCPExecutor(realSchema()).Execute(tagRequestCtx(host), tool.Query, map[string]any{"tag": taggranttest.Tag + "x"})
		require.NoError(t, err)
		assert.Contains(t, string(out), `"code":"UNAUTHORIZED"`)
		assert.Contains(t, string(out), "holds no tag grant")
	})
	t.Run("no token is unauthorized", func(t *testing.T) {
		out, err := newMCPExecutor(realSchema()).Execute(context.Background(), tool.Query, map[string]any{"tag": taggranttest.Tag})
		require.NoError(t, err)
		assert.Contains(t, string(out), `"code":"UNAUTHORIZED"`)
	})
}

// A tag token reading a vehicle goes through the real directives on /query and
// on /mcp: refused as unauthorized outside the tag, and as retryable, with its
// message unmasked, when the org host gives no answer.
func TestTagTokenThroughTheRealDirectives(t *testing.T) {
	query := `{ signalsLatest(subject: "` + tagCar + `") { lastSeen } }`
	latest := mcpTool(t, "dq_get_latest_signals")

	t.Run("a vehicle outside the tag", func(t *testing.T) {
		host := &taggranttest.Host{}
		out, err := newMCPExecutor(realSchema()).Execute(tagRequestCtx(host), latest.Query, map[string]any{"subject": tagCar})
		require.NoError(t, err)
		assert.Contains(t, string(out), "token does not cover subject "+tagCar)
		assert.Contains(t, string(out), `"code":"UNAUTHORIZED"`)
		require.Len(t, host.Asked(), 1, "the MCP tool asked the org host through the same directive")
		assert.Equal(t, tagCar, host.Asked()[0].Vehicle)
	})
	t.Run("the org host gives no answer, on /mcp", func(t *testing.T) {
		host := &taggranttest.Host{}
		host.SetDown(true)
		out, err := newMCPExecutor(realSchema()).Execute(tagRequestCtx(host), latest.Query, map[string]any{"subject": tagCar})
		require.NoError(t, err)
		assert.Contains(t, string(out), taggrant.UnavailableMessage)
		assert.Contains(t, string(out), `"code":"SERVICE_UNAVAILABLE"`)
		assert.NotContains(t, string(out), "503 Service Unavailable", "the host's own words stay in the log")
	})
	t.Run("the org host gives no answer, on /query", func(t *testing.T) {
		host := &taggranttest.Host{}
		host.SetDown(true)
		rec := httptest.NewRecorder()
		body, _ := json.Marshal(map[string]string{"query": query})
		req := httptest.NewRequest(http.MethodPost, "/query", strings.NewReader(string(body))).WithContext(tagRequestCtx(host))
		req.Header.Set("Content-Type", "application/json")
		newServer(realSchema()).ServeHTTP(rec, req)
		assert.Contains(t, rec.Body.String(), taggrant.UnavailableMessage)
		assert.Contains(t, rec.Body.String(), `"code":"SERVICE_UNAVAILABLE"`)
		assert.NotContains(t, rec.Body.String(), "internal server error")
	})
	t.Run("no resolver: the tag grant grants nothing", func(t *testing.T) {
		out, err := newMCPExecutor(realSchema()).Execute(tagRequestCtx(nil), latest.Query, map[string]any{"subject": tagCar})
		require.NoError(t, err)
		assert.Contains(t, string(out), "token does not cover subject "+tagCar)
	})
}

func TestNewTagGrantResolver(t *testing.T) {
	log := zerolog.Nop()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalECPrivateKey(priv)
	require.NoError(t, err)
	keyFile := filepath.Join(t.TempDir(), "dq.pem")
	require.NoError(t, os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600))

	// A local port nothing listens on: building the resolver sends nothing.
	all := config.Settings{OrgHostURL: "http://127.0.0.1:1", DauthURL: "http://127.0.0.1:1", DID: "did:web:dq.example", KeyFile: keyFile}

	t.Run("none set: off", func(t *testing.T) {
		r, err := newTagGrantResolver(&config.Settings{}, &log)
		require.NoError(t, err)
		assert.Nil(t, r)
	})
	t.Run("all set: on", func(t *testing.T) {
		r, err := newTagGrantResolver(&all, &log)
		require.NoError(t, err)
		assert.NotNil(t, r)
	})
	t.Run("some set: startup fails", func(t *testing.T) {
		s := all
		s.DID = ""
		_, err := newTagGrantResolver(&s, &log)
		require.ErrorContains(t, err, "DQ_DID missing")
	})
	t.Run("a key file that cannot be read: startup fails", func(t *testing.T) {
		s := all
		s.KeyFile = filepath.Join(t.TempDir(), "absent.pem")
		_, err := newTagGrantResolver(&s, &log)
		require.ErrorContains(t, err, "tag grants")
	})
	t.Run("a TTL that does not parse: startup fails", func(t *testing.T) {
		s := all
		s.TagGrantTTL = "soon"
		_, err := newTagGrantResolver(&s, &log)
		require.ErrorContains(t, err, "TAG_GRANT_TTL")
	})
}

func mustTime(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return t
}
