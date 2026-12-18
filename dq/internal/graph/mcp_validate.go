package graph

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/vektah/gqlparser/v2/ast"
)

// MaxMCPSignalEntries caps signalRequests / signalNames. dq's complexity limit
// is 100 (one point per selected field), so no valid query can use more; the
// cap also bounds the work done before that limit is evaluated.
const MaxMCPSignalEntries = 100

const (
	toolTimeSeries = "dq_get_signals_time_series"
	toolLatest     = "dq_get_latest_signals"
	maxMCPBody     = 1 << 20
)

// normalizeSignalArgs validates the free-form signal arguments of the two
// override tools against the schema and returns arguments in which every
// string that will reach the query text was produced here from schema names:
//
//	signalRequests -> [{name, agg, alias, sel}] (alias is "<name>_<AGG>: " when
//	                  the name is requested more than once, else "")
//	signalNames    -> ["speed {timestamp value}", ...]
//
// Duplicate detection is a single counting pass.
func normalizeSignalArgs(tool string, args map[string]any) (map[string]any, error) {
	out := make(map[string]any, len(args))
	for k, v := range args {
		out[k] = v
	}
	switch tool {
	case toolTimeSeries:
		raw, present := args["signalRequests"]
		if !present {
			return out, nil
		}
		list, ok := raw.([]any)
		if !ok {
			return nil, fmt.Errorf("signalRequests must be an array of {name, agg}")
		}
		if len(list) > MaxMCPSignalEntries {
			return nil, fmt.Errorf("signalRequests has %d entries; the limit is %d", len(list), MaxMCPSignalEntries)
		}
		type req struct{ name, agg, sel string }
		reqs := make([]req, len(list))
		count := make(map[string]int, len(list))
		agg := parsedSchema.Types["SignalAggregations"]
		for i, item := range list {
			m, ok := item.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("signalRequests[%d] must be an object {name, agg}", i)
			}
			name, ok := m["name"].(string)
			if !ok {
				return nil, fmt.Errorf("signalRequests[%d].name must be a string", i)
			}
			a, ok := m["agg"].(string)
			if !ok {
				return nil, fmt.Errorf("signalRequests[%d].agg must be a string", i)
			}
			f := agg.Fields.ForName(name)
			arg := (*ast.ArgumentDefinition)(nil)
			if f != nil {
				arg = f.Arguments.ForName("agg")
			}
			if f == nil || arg == nil {
				return nil, fmt.Errorf("unknown signal %.80q", name)
			}
			enum := parsedSchema.Types[arg.Type.Name()]
			if enum == nil || enum.EnumValues.ForName(a) == nil {
				return nil, fmt.Errorf("invalid aggregation %.40q for %s; valid: %s", a, name, strings.Join(enumNames(enum), ", "))
			}
			sel := ""
			if f.Type.Name() == "Location" {
				sel = " " + locationSelection
			}
			reqs[i] = req{name, a, sel}
			count[name]++
		}
		norm := make([]any, len(reqs))
		for i, r := range reqs {
			alias := ""
			if count[r.name] > 1 {
				alias = r.name + "_" + r.agg + ": "
			}
			norm[i] = map[string]any{"name": r.name, "agg": r.agg, "alias": alias, "sel": r.sel}
		}
		out["signalRequests"] = norm
	case toolLatest:
		raw, present := args["signalNames"]
		if !present {
			return out, nil
		}
		list, ok := raw.([]any)
		if !ok {
			return nil, fmt.Errorf("signalNames must be an array of strings")
		}
		if len(list) > MaxMCPSignalEntries {
			return nil, fmt.Errorf("signalNames has %d entries; the limit is %d", len(list), MaxMCPSignalEntries)
		}
		coll := parsedSchema.Types["SignalCollection"]
		norm := make([]any, len(list))
		for i, item := range list {
			name, ok := item.(string)
			if !ok {
				return nil, fmt.Errorf("signalNames[%d] must be a string", i)
			}
			f := coll.Fields.ForName(name)
			if f == nil || f.Type.Name() == "Time" || strings.HasPrefix(name, "__") {
				return nil, fmt.Errorf("unknown signal %.80q", name)
			}
			if f.Type.Name() == "SignalLocation" {
				norm[i] = name + " {timestamp value " + locationSelection + "}"
			} else {
				norm[i] = name + " {timestamp value}"
			}
		}
		out["signalNames"] = norm
	}
	return out, nil
}

func enumNames(def *ast.Definition) []string {
	if def == nil {
		return nil
	}
	var n []string
	for _, v := range def.EnumValues {
		n = append(n, v.Name)
	}
	return n
}

// NormalizeSignalToolCalls wraps the MCP HTTP handler. For tools/call of the
// two override tools it validates and rewrites the signal arguments (see
// normalizeSignalArgs) before server-garage renders them into a query; a bad
// call is answered with a tool error and never reaches the handler.
func NormalizeSignalToolCalls(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Body == nil {
			next.ServeHTTP(w, r)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxMCPBody))
		if err != nil {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		pass := func(b []byte) {
			r.Body = io.NopCloser(bytes.NewReader(b))
			r.ContentLength = int64(len(b))
			next.ServeHTTP(w, r)
		}
		trimmed := bytes.TrimSpace(body)
		if len(trimmed) > 0 && trimmed[0] == '[' {
			if bytes.Contains(body, []byte(toolTimeSeries)) || bytes.Contains(body, []byte(toolLatest)) {
				http.Error(w, "batch requests to the signals tools are not supported", http.StatusBadRequest)
				return
			}
			pass(body)
			return
		}
		var msg struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				Name      string         `json:"name"`
				Arguments map[string]any `json:"arguments"`
			} `json:"params"`
		}
		if json.Unmarshal(body, &msg) != nil || msg.Method != "tools/call" ||
			(msg.Params.Name != toolTimeSeries && msg.Params.Name != toolLatest) {
			pass(body)
			return
		}
		norm, err := normalizeSignalArgs(msg.Params.Name, msg.Params.Arguments)
		if err != nil {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      msg.ID,
				"result": map[string]any{
					"isError": true,
					"content": []any{map[string]any{"type": "text", "text": err.Error()}},
				},
			})
			return
		}
		var full map[string]any
		if json.Unmarshal(body, &full) != nil {
			pass(body)
			return
		}
		params, _ := full["params"].(map[string]any)
		params["arguments"] = norm
		nb, err := json.Marshal(full)
		if err != nil {
			pass(body)
			return
		}
		pass(nb)
	})
}
