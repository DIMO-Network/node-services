package graph

import (
	"bytes"
	"encoding/json"
	"errors"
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
)

// normalizeSignalArgs gives callers friendly errors for the free-form signal
// arguments of the two override tools and, for the time series tool, computes
// the "alias" key ("<name>_<AGG>: " when a name is requested more than once)
// in a single counting pass. It is not a security boundary: the selection
// templates validate everything again and only emit schema names.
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
		type req struct{ name, agg string }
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
			reqs[i] = req{name, a}
			count[name]++
		}
		norm := make([]any, len(reqs))
		for i, r := range reqs {
			alias := ""
			if count[r.name] > 1 {
				alias = r.name + "_" + r.agg + ": "
			}
			norm[i] = map[string]any{"name": r.name, "agg": r.agg, "alias": alias}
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
		for i, item := range list {
			name, ok := item.(string)
			if !ok {
				return nil, fmt.Errorf("signalNames[%d] must be a string", i)
			}
			f := coll.Fields.ForName(name)
			if f == nil || f.Type.Name() == "Time" || strings.HasPrefix(name, "__") {
				return nil, fmt.Errorf("unknown signal %.80q", name)
			}
		}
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

// exactObject splits a JSON object into its raw members. It fails on a
// duplicate key and on any key that is not an exact match of, but case-folds
// to, one of guarded (encoding/json would match those case-insensitively and
// the MCP SDK would not).
func exactObject(raw []byte, guarded ...string) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, errors.New("not a JSON object")
	}
	out := map[string]json.RawMessage{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, _ := tok.(string)
		if _, dup := out[key]; dup {
			return nil, fmt.Errorf("duplicate key %q", key)
		}
		for _, g := range guarded {
			if key != g && strings.EqualFold(key, g) {
				return nil, fmt.Errorf("key %q must be spelled %q", key, g)
			}
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, err
		}
		out[key] = v
	}
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, errors.New("trailing data")
	}
	return out, nil
}

// NormalizeSignalToolCalls wraps the MCP HTTP handler. For tools/call of the
// two override tools it validates the signal arguments for friendly errors
// and adds the duplicate-signal aliases before server-garage renders the
// selection template. It is not relied on for safety (the templates are);
// it fails closed on anything it cannot parse exactly: array (batch) bodies
// are all rejected, and an envelope with duplicate or wrongly-cased
// method/params/name/arguments keys is a 400. It reads at most maxBody bytes
// of a body (413 over it; any other read error, such as a client hang-up, is
// a 400); pass the server's own body cap so MCP takes what /query takes.
func NormalizeSignalToolCalls(next http.Handler, maxBody int64) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Body == nil {
			next.ServeHTTP(w, r)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
		if err != nil {
			if _, tooLarge := errors.AsType[*http.MaxBytesError](err); tooLarge {
				http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
				return
			}
			http.Error(w, "could not read request body", http.StatusBadRequest)
			return
		}
		pass := func(b []byte) {
			r.Body = io.NopCloser(bytes.NewReader(b))
			r.ContentLength = int64(len(b))
			next.ServeHTTP(w, r)
		}
		if t := bytes.TrimSpace(body); len(t) > 0 && t[0] == '[' {
			http.Error(w, "batch requests are not supported", http.StatusBadRequest)
			return
		}
		env, err := exactObject(body, "method", "params")
		if err != nil {
			if t := bytes.TrimSpace(body); len(t) > 0 && t[0] == '{' {
				http.Error(w, "malformed request: "+err.Error(), http.StatusBadRequest)
				return
			}
			pass(body) // not an object: the MCP handler rejects it
			return
		}
		var method string
		if json.Unmarshal(env["method"], &method) != nil || method != "tools/call" {
			pass(body)
			return
		}
		params, err := exactObject(env["params"], "name", "arguments")
		if err != nil {
			http.Error(w, "malformed params: "+err.Error(), http.StatusBadRequest)
			return
		}
		var tool string
		if json.Unmarshal(params["name"], &tool) != nil || (tool != toolTimeSeries && tool != toolLatest) {
			pass(body)
			return
		}
		args := map[string]any{}
		if raw, ok := params["arguments"]; ok {
			dec := json.NewDecoder(bytes.NewReader(raw))
			dec.UseNumber()
			if dec.Decode(&args) != nil || args == nil {
				pass(body) // the MCP handler reports the bad arguments
				return
			}
		}
		norm, err := normalizeSignalArgs(tool, args)
		if err != nil {
			w.Header().Set("Content-Type", "application/json")
			id := env["id"]
			if len(id) == 0 {
				id = json.RawMessage("null")
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      id,
				"result": map[string]any{
					"isError": true,
					"content": []any{map[string]any{"type": "text", "text": err.Error()}},
				},
			})
			return
		}
		nargs, err := json.Marshal(norm)
		if err != nil {
			pass(body)
			return
		}
		params["arguments"] = nargs
		np, err1 := json.Marshal(params)
		env["params"] = np
		nb, err2 := json.Marshal(env)
		if err1 != nil || err2 != nil {
			pass(body)
			return
		}
		pass(nb)
	})
}
