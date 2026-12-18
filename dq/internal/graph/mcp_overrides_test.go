package graph

import (
	"strings"
	"testing"
	"text/template"

	"github.com/DIMO-Network/server-garage/pkg/mcpserver"
	"github.com/stretchr/testify/require"
	"github.com/vektah/gqlparser/v2"
)

func findTool(t *testing.T, tools []mcpserver.ToolDefinition, name string) mcpserver.ToolDefinition {
	t.Helper()
	for _, tool := range tools {
		if tool.Name == name {
			return tool
		}
	}
	t.Fatalf("tool %q not found", name)
	return mcpserver.ToolDefinition{}
}

// renderTool renders the tool's selection template with args, splices it into
// the query and requires the result to validate against dq's schema.
func renderTool(t *testing.T, name string, args map[string]any) (selection, query string) {
	t.Helper()
	out, err := OverrideMCPTools(MCPTools)
	require.NoError(t, err)
	tool := findTool(t, out, name)
	tmpl, err := template.New(name).Option("missingkey=error").Parse(tool.SelectionTemplate)
	require.NoError(t, err)
	var buf strings.Builder
	require.NoError(t, tmpl.Execute(&buf, args))
	query = strings.Replace(tool.Query, mcpserver.SelectionPlaceholder, buf.String(), 1)
	_, errs := gqlparser.LoadQuery(parsedSchema, query)
	require.Empty(t, errs, "rendered query must validate against the schema: %s", query)
	return buf.String(), query
}

func requests(pairs ...[2]string) map[string]any {
	var rs []any
	for _, p := range pairs {
		rs = append(rs, map[string]any{"name": p[0], "agg": p[1]})
	}
	return map[string]any{"signalRequests": rs}
}

func TestSignalsTimeSeries_SingleAggKeepsPlainKey(t *testing.T) {
	sel, _ := renderTool(t, "dq_get_signals_time_series", requests([2]string{"speed", "AVG"}))
	require.Contains(t, sel, "speed(agg: AVG)")
	require.NotContains(t, sel, "speed_AVG")
}

func TestSignalsTimeSeries_RepeatedSignalAliased(t *testing.T) {
	sel, _ := renderTool(t, "dq_get_signals_time_series", requests(
		[2]string{"speed", "MIN"}, [2]string{"speed", "MAX"}, [2]string{"currentLocationCoordinates", "LAST"}))
	require.Contains(t, sel, "speed_MIN: speed(agg: MIN)")
	require.Contains(t, sel, "speed_MAX: speed(agg: MAX)")
	require.Contains(t, sel, "currentLocationCoordinates(agg: LAST) "+locationSelection)
	require.NotContains(t, sel, "currentLocationCoordinates_LAST")
}

func TestSignalsTimeSeries_DuplicateIdenticalRequest(t *testing.T) {
	sel, _ := renderTool(t, "dq_get_signals_time_series", requests([2]string{"speed", "AVG"}, [2]string{"speed", "AVG"}))
	require.Contains(t, sel, "speed_AVG: speed(agg: AVG)")
}

func TestSignalsTimeSeries_RepeatedLocationAliased(t *testing.T) {
	sel, _ := renderTool(t, "dq_get_signals_time_series", requests(
		[2]string{"currentLocationCoordinates", "FIRST"}, [2]string{"currentLocationCoordinates", "LAST"}))
	require.Contains(t, sel, "currentLocationCoordinates_FIRST: currentLocationCoordinates(agg: FIRST) "+locationSelection)
	require.Contains(t, sel, "currentLocationCoordinates_LAST: currentLocationCoordinates(agg: LAST) "+locationSelection)
}

func TestLatestSignals_SelectsNamedSignals(t *testing.T) {
	sel, _ := renderTool(t, "dq_get_latest_signals", map[string]any{
		"signalNames": []any{"speed", "currentLocationCoordinates"},
	})
	require.Contains(t, sel, "speed {timestamp value}")
	require.Contains(t, sel, "currentLocationCoordinates {timestamp value "+locationSelection+"}")
}

func TestOverrideMCPTools_PatchesToolsWithoutMutatingInput(t *testing.T) {
	out, err := OverrideMCPTools(MCPTools)
	require.NoError(t, err)
	require.Len(t, out, len(MCPTools))
	for _, name := range []string{"dq_get_signals_time_series", "dq_get_latest_signals"} {
		tool := findTool(t, out, name)
		require.Contains(t, tool.Query, mcpserver.SelectionPlaceholder)
		require.NotEmpty(t, tool.SelectionTemplate)
		last := tool.Args[len(tool.Args)-1]
		require.True(t, last.ToolOnly)
		require.True(t, last.Required)

		orig := findTool(t, MCPTools, name)
		require.NotContains(t, orig.Query, mcpserver.SelectionPlaceholder)
		require.Empty(t, orig.SelectionTemplate)
	}
}

func TestOverrideMCPTools_MissingToolErrors(t *testing.T) {
	var trimmed []mcpserver.ToolDefinition
	for _, tool := range MCPTools {
		if tool.Name != "dq_get_latest_signals" {
			trimmed = append(trimmed, tool)
		}
	}
	_, err := OverrideMCPTools(trimmed)
	require.Error(t, err)
	_, err = OverrideMCPTools(nil)
	require.Error(t, err)
}
