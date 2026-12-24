package app

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"text/template"

	"github.com/DIMO-Network/node-services/dq/internal/graph"
	"github.com/DIMO-Network/node-services/dq/internal/repositories"
	"github.com/DIMO-Network/server-garage/pkg/mcpserver"
	"github.com/stretchr/testify/require"
	"github.com/vektah/gqlparser/v2/ast"
	"github.com/vektah/gqlparser/v2/lexer"
)

func limitsSchema(t *testing.T) *graph.Config {
	t.Helper()
	return signalsSchema(t, budgetFake{buckets: 1}, repositories.WithMaxSignalResponseBytes(15_000))
}

// limitRunners runs a query on /query and on the MCP executor and returns the
// response body, or for the MCP executor the operation error text.
func limitRunners(t *testing.T) map[string]func(string) string {
	t.Helper()
	runners := budgetRunners(t, limitsSchema)
	mcp := newMCPExecutor(graph.NewExecutableSchema(*limitsSchema(t)))
	runners["mcp"] = func(q string) string {
		out, err := mcp.Execute(context.Background(), q, nil)
		if err != nil {
			return err.Error()
		}
		return string(out)
	}
	return runners
}

func countTokens(t *testing.T, q string) int {
	t.Helper()
	lex := lexer.New(&ast.Source{Input: q})
	n := 0
	for {
		tok, err := lex.ReadToken()
		require.NoError(t, err)
		if tok.Kind == lexer.EOF {
			return n
		}
		n++
	}
}

// A query over the parser token limit is refused before validation, on /query
// and on the MCP executor.
func TestQueryPolicy_TokenLimit(t *testing.T) {
	over := "{" + strings.Repeat("__typename ", maxQueryTokens+1) + "}"
	under := "{" + strings.Repeat("__typename ", maxQueryTokens/2) + "}"
	for name, run := range limitRunners(t) {
		t.Run(name, func(t *testing.T) {
			require.Contains(t, run(over), "exceeded token limit")
			require.NotContains(t, run(under), "exceeded token limit")
		})
	}
}

// Alternating two fields under one alias makes about n^2/4 validation errors
// from a small body; the list is capped at maxValidationErrors plus a summary.
func TestQueryPolicy_ValidationErrorCap(t *testing.T) {
	var b strings.Builder
	b.WriteString("{ signalsLatest(subject: \"did:x\") { ")
	for range 100 {
		b.WriteString("a:lastSeen a:__typename ")
	}
	b.WriteString("} }")
	q := b.String()
	require.Less(t, countTokens(t, q), maxQueryTokens)
	for name, run := range limitRunners(t) {
		t.Run(name, func(t *testing.T) {
			body := run(q)
			require.Less(t, len(body), 16<<10)
			require.Contains(t, body, "too many validation errors")
			require.Equal(t, maxValidationErrors, strings.Count(body, "conflict because"))
			if name == "http" {
				var resp struct {
					Errors []struct{ Message string } `json:"errors"`
				}
				require.NoError(t, json.Unmarshal([]byte(body), &resp), body)
				require.Len(t, resp.Errors, maxValidationErrors+1)
			}
		})
	}
}

// Both MCP override templates, rendered at MaxMCPSignalEntries with the
// costliest (location) signal, stay under the parser token limit and the query
// size limits, even when every entry is the same.
func TestQueryPolicy_MCPTemplatesFitLimits(t *testing.T) {
	tools, err := graph.OverrideMCPTools(graph.MCPTools)
	require.NoError(t, err)
	reqs := make([]any, graph.MaxMCPSignalEntries)
	names := make([]any, graph.MaxMCPSignalEntries)
	for i := range reqs {
		reqs[i] = map[string]any{"name": "currentLocationCoordinates", "agg": "LAST"}
		names[i] = "currentLocationCoordinates"
	}
	args := map[string]map[string]any{
		"dq_get_signals_time_series": {"signalRequests": reqs},
		"dq_get_latest_signals":      {"signalNames": names},
	}
	for name, a := range args {
		var tool *mcpserver.ToolDefinition
		for i := range tools {
			if tools[i].Name == name {
				tool = &tools[i]
			}
		}
		require.NotNil(t, tool, name)
		tmpl, err := template.New(name).Option("missingkey=error").Parse(tool.SelectionTemplate)
		require.NoError(t, err)
		var sel strings.Builder
		require.NoError(t, tmpl.Execute(&sel, a))
		q := strings.Replace(tool.Query, mcpserver.SelectionPlaceholder, sel.String(), 1)
		require.NotContains(t, sel.String(), "tooManySignalsRequested")
		n := countTokens(t, q)
		t.Logf("%s: %d tokens", name, n)
		require.Less(t, n, maxQueryTokens, fmt.Sprintf("%s over the token limit", name))
		require.NoError(t, sizeError(t, q), name)
	}
}

func TestMaxHTTPBodyBytes(t *testing.T) {
	require.Equal(t, 256<<10, MaxHTTPBodyBytes)
}
