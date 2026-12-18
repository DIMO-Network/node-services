package graph

import (
	"fmt"

	"github.com/DIMO-Network/server-garage/pkg/mcpserver"
)

// OverrideMCPTools patches the mcpgen-generated MCPTools slice so the two
// shortcut tools that wrap `signals` and `signalsLatest` actually work.
//
// Neither GraphQL field declares per-signal arguments — callers name signals
// by field-selection (e.g. `speed(agg: AVG)`). mcpgen, which builds a single
// static query string per tool, can't express that shape. The two tools
// therefore shipped with a selection of only `timestamp` / `lastSeen` and
// returned empty data.
//
// Rather than change the GraphQL schema, this override uses the templated
// selection + tool-only-argument features from server-garage (v0.3.0) to
// reshape the two ToolDefinitions at startup:
//
//   - SelectionTemplate renders the concrete selection set at call time
//     from the supplied signal list.
//   - A ToolOnly ArgDefinition lets the model pass that list in, without
//     the argument flowing through to the GraphQL executor.
//
// The GraphQL schema is untouched.
//
// SECURITY: server-garage renders SelectionTemplate with the raw, unescaped
// tool arguments and offers no validation hook, and the template runs before
// gqlgen's complexity limit. The templates here therefore trust their input
// completely; NormalizeSignalToolCalls (mcp_validate.go) sits in front of the
// MCP handler, validates every signal name and aggregation against the schema,
// caps the list length, and rewrites the arguments into the exact strings the
// templates splice in.
//
// Returns an error if either tool is missing from the generated slice, so a
// rename in mcpgen output fails startup instead of silently shipping the
// original empty-selection tools.
func OverrideMCPTools(tools []mcpserver.ToolDefinition) ([]mcpserver.ToolDefinition, error) {
	out := make([]mcpserver.ToolDefinition, len(tools))
	copy(out, tools)
	overridden := make(map[string]bool, 2)
	for i := range out {
		switch out[i].Name {
		case "dq_get_signals_time_series":
			overrideSignalsTimeSeries(&out[i])
			overridden[out[i].Name] = true
		case "dq_get_latest_signals":
			overrideLatestSignals(&out[i])
			overridden[out[i].Name] = true
		}
	}
	for _, name := range []string{"dq_get_signals_time_series", "dq_get_latest_signals"} {
		if !overridden[name] {
			return nil, fmt.Errorf("graph: OverrideMCPTools did not find tool %q in generated MCPTools; mcpgen output may have renamed it", name)
		}
	}
	return out, nil
}

func overrideSignalsTimeSeries(t *mcpserver.ToolDefinition) {
	t.Description = "Get aggregated time series for a named list of float or location signals. Pass signalRequests as [{name, agg}] (e.g. [{name:\"speed\",agg:\"AVG\"},{name:\"currentLocationCoordinates\",agg:\"LAST\"}]). Returns buckets of {timestamp, <signal>: <value>, ...}; a signal requested with more than one aggregation comes back once per aggregation as <signal>_<AGG> (e.g. speed_MIN, speed_MAX); location signals yield {latitude, longitude, hdop} values. Signal names come from dq_get_available_signals. Aggregations for float signals: AVG, MED, MAX, MIN, RAND, FIRST, LAST; for location signals: AVG, RAND, FIRST, LAST."
	t.Query = `query($subject: String!, $interval: String!, $from: Time!, $to: Time!, $filter: SignalFilter) { signals(subject: $subject, interval: $interval, from: $from, to: $to, filter: $filter) { __MCPGEN_SELECTION__ } }`
	t.SelectionTemplate = "timestamp{{range .signalRequests}} {{.alias}}{{.name}}(agg: {{.agg}}){{.sel}}{{end}}"
	t.Args = append(t.Args, mcpserver.ArgDefinition{
		Name:        "signalRequests",
		Type:        "array",
		ItemsType:   "object",
		Required:    true,
		ToolOnly:    true,
		Description: "List of {name, agg} pairs specifying which signals to aggregate. Each `name` is a signal field name. For float signals `agg` is one of AVG, MED, MAX, MIN, RAND, FIRST, LAST; for location signals one of AVG, RAND, FIRST, LAST.",
	})
}

func overrideLatestSignals(t *mcpserver.ToolDefinition) {
	t.Description = "Get the most recent value for a named list of signals. Pass signalNames as an array of strings (e.g. [\"speed\",\"currentLocationCoordinates\"]). Float signals return {timestamp, value}; location signals return {timestamp, value: {latitude, longitude, hdop}}. Signal names come from dq_get_available_signals."
	t.Query = `query($subject: String!, $filter: SignalFilter) { signalsLatest(subject: $subject, filter: $filter) { __MCPGEN_SELECTION__ } }`
	t.SelectionTemplate = "lastSeen{{range .signalNames}} {{.}}{{end}}"
	t.Args = append(t.Args, mcpserver.ArgDefinition{
		Name:        "signalNames",
		Type:        "array",
		ItemsType:   "string",
		Required:    true,
		ToolOnly:    true,
		Description: "List of float- or location-signal field names to return the latest value for.",
	})
}

// locationSelection is the subfield selection required for location-valued
// signals; dq's Location type has exactly these fields.
const locationSelection = "{ latitude longitude hdop }"
