package graph

import (
	"fmt"
	"sort"
	"strings"

	"github.com/DIMO-Network/server-garage/pkg/mcpserver"
	"github.com/vektah/gqlparser/v2/ast"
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
// tool arguments and has no validation hook. The templates are therefore the
// guarantee: they are generated from parsedSchema and only ever write schema
// field names and enum values (matched with eq against the caller's strings)
// into the query. Anything else renders a marker field (see the reject*
// constants) that fails GraphQL validation, so no caller text reaches the
// query whatever transport or parser delivered it. NormalizeSignalToolCalls
// (mcp_validate.go) adds friendly errors and the duplicate-signal aliases in
// front of this, but nothing depends on it.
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
	kinds, aggs := timeSeriesAggregations()
	t.Description = "Get aggregated time series for a named list of " + kinds + " signals. Pass signalRequests as [{name, agg}] (e.g. [{name:\"speed\",agg:\"AVG\"},{name:\"currentLocationCoordinates\",agg:\"LAST\"}]). Returns buckets of {timestamp, <signal>: <value>, ...}; a signal requested with more than one aggregation comes back once per aggregation as <signal>_<AGG> (e.g. speed_MIN, speed_MAX); location signals yield {latitude, longitude, hdop} values. Signal names come from dq_get_available_signals. Aggregations " + aggs + "."
	t.Query = `query($subject: String!, $interval: String!, $from: Time!, $to: Time!, $filter: SignalFilter) { signals(subject: $subject, interval: $interval, from: $from, to: $to, filter: $filter) { __MCPGEN_SELECTION__ } }`
	t.SelectionTemplate = timeSeriesSelectionTemplate()
	t.Args = append(t.Args, mcpserver.ArgDefinition{
		Name:        "signalRequests",
		Type:        "array",
		ItemsType:   "object",
		Required:    true,
		ToolOnly:    true,
		Description: "List of {name, agg} pairs specifying which signals to aggregate. Each `name` is a signal field name; `agg` is one of the aggregations " + aggs + ".",
	})
}

func overrideLatestSignals(t *mcpserver.ToolDefinition) {
	t.Description = "Get the most recent value for a named list of signals. Pass signalNames as an array of strings (e.g. [\"speed\",\"currentLocationCoordinates\"]). Float and string signals return {timestamp, value}; location signals return {timestamp, value: {latitude, longitude, hdop}}. Signal names come from dq_get_available_signals."
	t.Query = `query($subject: String!, $filter: SignalFilter) { signalsLatest(subject: $subject, filter: $filter) { __MCPGEN_SELECTION__ } }`
	t.SelectionTemplate = latestSelectionTemplate()
	t.Args = append(t.Args, mcpserver.ArgDefinition{
		Name:        "signalNames",
		Type:        "array",
		ItemsType:   "string",
		Required:    true,
		ToolOnly:    true,
		Description: "List of float, string or location signal field names to return the latest value for.",
	})
}

// locationSelection is the subfield selection required for location-valued
// signals; dq's Location type has exactly these fields.
const locationSelection = "{ latitude longitude hdop }"

// Marker fields rendered for rejected input. Each fails GraphQL validation
// with `Cannot query field "<marker>" on type ...`, which names the problem.
const (
	rejectUnknownSignal = "unknownSignalName"
	rejectBadAgg        = "invalidAggregationForSignal"
)

// rejectTooMany is the marker for a list over MaxMCPSignalEntries.
var rejectTooMany = fmt.Sprintf("tooManySignalsRequested_limit_%d", MaxMCPSignalEntries)

// timeSeriesAggregations describes, from parsedSchema, the signal kinds the
// time series template accepts ("float, location or string") and each kind's
// aggregations ("for float signals: AVG, ...; for location signals: ..."),
// so the tool text always matches what the template accepts.
func timeSeriesAggregations() (kinds, aggs string) {
	byKind := map[string][]string{}
	if def := parsedSchema.Types["SignalAggregations"]; def != nil {
		for _, f := range def.Fields {
			a := aggArg(f)
			if a == nil || strings.HasPrefix(f.Name, "__") {
				continue
			}
			kind := strings.ToLower(f.Type.Name())
			if _, seen := byKind[kind]; seen {
				continue
			}
			byKind[kind] = enumNames(parsedSchema.Types[a.Type.Name()])
		}
	}
	names := make([]string, 0, len(byKind))
	for k := range byKind {
		names = append(names, k)
	}
	sort.Strings(names)
	parts := make([]string, len(names))
	for i, k := range names {
		parts[i] = "for " + k + " signals: " + strings.Join(byKind[k], ", ")
	}
	switch len(names) {
	case 0:
	case 1:
		kinds = names[0]
	default:
		kinds = strings.Join(names[:len(names)-1], ", ") + " or " + names[len(names)-1]
	}
	return kinds, strings.Join(parts, "; ")
}

type signalGroup struct {
	names     []string
	aggs      []string // nil for the latest tool
	selection string   // suffix after the field
}

// groupFields groups the signal fields (non-Time) of typeName by key.
func groupFields(typeName string, key func(*ast.FieldDefinition) string, group func(*ast.FieldDefinition) signalGroup) []signalGroup {
	def := parsedSchema.Types[typeName]
	if def == nil {
		return nil
	}
	by := map[string]*signalGroup{}
	for _, f := range def.Fields {
		if f.Type.Name() == "Time" || strings.HasPrefix(f.Name, "__") {
			continue
		}
		k := key(f)
		g := by[k]
		if g == nil {
			ng := group(f)
			g = &ng
			by[k] = g
		}
		g.names = append(g.names, f.Name)
	}
	keys := make([]string, 0, len(by))
	for k := range by {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]signalGroup, 0, len(keys))
	for _, k := range keys {
		sort.Strings(by[k].names)
		out = append(out, *by[k])
	}
	return out
}

// oneOf renders a text/template expression true when ref equals any value.
func oneOf(ref string, values []string) string {
	terms := make([]string, len(values))
	for i, v := range values {
		terms[i] = fmt.Sprintf("(eq %s %q)", ref, v)
	}
	if len(terms) == 1 {
		return terms[0]
	}
	return "or " + strings.Join(terms, " ")
}

func aggArg(f *ast.FieldDefinition) *ast.ArgumentDefinition { return f.Arguments.ForName("agg") }

// timeSeriesSelectionTemplate renders one field per signalRequests entry from
// SignalAggregations. The optional "alias" entry key (set by the wrapper for a
// signal requested more than once) is emitted only when it equals "<name>_<agg>: ".
func timeSeriesSelectionTemplate() string {
	groups := groupFields("SignalAggregations",
		func(f *ast.FieldDefinition) string {
			if a := aggArg(f); a != nil {
				return a.Type.Name()
			}
			return ""
		},
		func(f *ast.FieldDefinition) signalGroup {
			g := signalGroup{}
			if a := aggArg(f); a != nil {
				for _, v := range parsedSchema.Types[a.Type.Name()].EnumValues {
					g.aggs = append(g.aggs, v.Name)
				}
			}
			if f.Type.Name() == "Location" {
				g.selection = " " + locationSelection
			}
			return g
		})
	var b strings.Builder
	fmt.Fprintf(&b, "{{if gt (len .signalRequests) %d}}%s{{else}}timestamp{{range .signalRequests}} ", MaxMCPSignalEntries, rejectTooMany)
	first := true
	for _, g := range groups {
		if len(g.aggs) == 0 {
			continue
		}
		kw := "else if"
		if first {
			kw, first = "if", false
		}
		fmt.Fprintf(&b, "{{%s %s}}{{if %s}}{{$a := index . \"alias\"}}{{if and $a (eq $a (printf \"%%s_%%s: \" .name .agg))}}{{$a}}{{end}}{{.name}}(agg: {{.agg}})%s{{else}}%s{{end}}",
			kw, oneOf(".name", g.names), oneOf(".agg", g.aggs), g.selection, rejectBadAgg)
	}
	if first {
		fmt.Fprintf(&b, "%s", rejectUnknownSignal)
	} else {
		fmt.Fprintf(&b, "{{else}}%s{{end}}", rejectUnknownSignal)
	}
	b.WriteString("{{end}}{{end}}")
	return b.String()
}

// latestSelectionTemplate renders one field per signalNames entry from
// SignalCollection.
func latestSelectionTemplate() string {
	groups := groupFields("SignalCollection",
		func(f *ast.FieldDefinition) string { return f.Type.Name() },
		func(f *ast.FieldDefinition) signalGroup {
			if f.Type.Name() == "SignalLocation" {
				return signalGroup{selection: " " + locationSelection}
			}
			return signalGroup{}
		})
	var b strings.Builder
	fmt.Fprintf(&b, "{{if gt (len .signalNames) %d}}%s{{else}}lastSeen{{range .signalNames}} ", MaxMCPSignalEntries, rejectTooMany)
	for i, g := range groups {
		kw := "else if"
		if i == 0 {
			kw = "if"
		}
		fmt.Fprintf(&b, "{{%s %s}}{{.}} {timestamp value%s}", kw, oneOf(".", g.names), g.selection)
	}
	if len(groups) == 0 {
		b.WriteString(rejectUnknownSignal)
	} else {
		fmt.Fprintf(&b, "{{else}}%s{{end}}", rejectUnknownSignal)
	}
	b.WriteString("{{end}}{{end}}")
	return b.String()
}
