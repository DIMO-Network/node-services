package graph

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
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
	args, err = normalizeSignalArgs(name, args)
	require.NoError(t, err)
	tmpl, err := template.New(name).Option("missingkey=error").Parse(tool.SelectionTemplate)
	require.NoError(t, err)
	var buf strings.Builder
	require.NoError(t, tmpl.Execute(&buf, args))
	query = strings.Replace(tool.Query, mcpserver.SelectionPlaceholder, buf.String(), 1)
	_, errs := gqlparser.LoadQueryWithRules(parsedSchema, query, nil) // nil = default validation rules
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

func names(n int) map[string]any {
	var rs []any
	for i := 0; i < n; i++ {
		rs = append(rs, map[string]any{"name": "speed", "agg": "AVG"})
	}
	return map[string]any{"signalRequests": rs}
}

func TestNormalize_RejectsHostileInput(t *testing.T) {
	cases := []struct {
		name, tool string
		args       map[string]any
		want       string
	}{
		{"hostile name", toolTimeSeries, requests([2]string{`x } other: signals(subject:"d") { timestamp`, "AVG"}), `unknown signal "x } other`},
		{"hostile agg", toolTimeSeries, requests([2]string{"speed", `AVG) other: signalsLatest(subject:"x") { lastSeen } y: speed(agg: AVG`}), `invalid aggregation "AVG) other`},
		{"unknown signal", toolTimeSeries, requests([2]string{"notASignal", "AVG"}), `unknown signal "notASignal"`},
		{"float agg on location", toolTimeSeries, requests([2]string{"currentLocationCoordinates", "MED"}), `invalid aggregation "MED" for currentLocationCoordinates`},
		{"latest hostile", toolLatest, map[string]any{"signalNames": []any{"speed } x: lastSeen {"}}, `unknown signal "speed } x`},
		{"latest lastSeen", toolLatest, map[string]any{"signalNames": []any{"lastSeen"}}, `unknown signal "lastSeen"`},
		{"too many requests", toolTimeSeries, names(101), "signalRequests has 101 entries; the limit is 100"},
		{"too many names", toolLatest, map[string]any{"signalNames": make([]any, 101)}, "signalNames has 101 entries; the limit is 100"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := normalizeSignalArgs(tc.tool, tc.args)
			require.Error(t, err)
			require.Contains(t, err.Error(), tc.want)
		})
	}
}

func TestNormalize_HundredEntriesAccepted(t *testing.T) {
	sel, _ := renderTool(t, toolTimeSeries, names(100))
	require.Equal(t, 100, strings.Count(sel, "speed_AVG: speed(agg: AVG)"))
}

func TestNormalizeSignalToolCalls_Middleware(t *testing.T) {
	var got string
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = string(b)
	})
	h := NormalizeSignalToolCalls(next, testMaxBody)
	post := func(body string) *httptest.ResponseRecorder {
		got = ""
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body)))
		return rec
	}

	rec := post(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"dq_get_latest_signals","arguments":{"subject":"s","signalNames":["speed } x"]}}}`)
	require.Empty(t, got, "rejected call must not reach the handler")
	require.Contains(t, rec.Body.String(), `"isError":true`)
	require.Contains(t, rec.Body.String(), `unknown signal`)
	require.Contains(t, rec.Body.String(), `"id":7`)

	post(`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"dq_get_latest_signals","arguments":{"subject":"s","signalNames":["speed"]}}}`)
	require.Contains(t, got, `"signalNames":["speed"]`)
	require.Contains(t, got, `"subject":"s"`)

	post(`{"jsonrpc":"2.0","id":9,"method":"tools/list"}`)
	require.Contains(t, got, "tools/list")

	rec = post(`[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"dq_get_latest_signals","arguments":{}}}]`)
	require.Equal(t, http.StatusBadRequest, rec.Code)
	require.Empty(t, got)
}

type recordingExec struct{ query string }

func (r *recordingExec) Execute(_ context.Context, q string, _ map[string]any) ([]byte, error) {
	r.query = q
	return []byte(`{"data":{}}`), nil
}

// TestNormalizeSignalToolCalls_EndToEnd runs real MCP tools/call requests
// through the wrapper and server-garage's handler and checks the query the
// executor receives.
func TestNormalizeSignalToolCalls_EndToEnd(t *testing.T) {
	tools, err := OverrideMCPTools(MCPTools)
	require.NoError(t, err)
	exec := &recordingExec{}
	mh, err := mcpserver.New(exec, "dq", "0", "dq", mcpserver.WithTools(tools), mcpserver.WithCondensedSchema("type Query { x: Int }"))
	require.NoError(t, err)
	h := NormalizeSignalToolCalls(mh, testMaxBody)

	call := func(args string) *httptest.ResponseRecorder {
		exec.query = ""
		body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"dq_get_signals_time_series","arguments":` + args + `}}`
		req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	base := `"subject":"did:x","interval":"1h","from":"2026-01-01T00:00:00Z","to":"2026-01-02T00:00:00Z",`
	call(`{` + base + `"signalRequests":[{"name":"speed","agg":"MIN"},{"name":"speed","agg":"MAX"},{"name":"currentLocationCoordinates","agg":"LAST"}]}`)
	require.Contains(t, exec.query, "speed_MIN: speed(agg: MIN)")
	require.Contains(t, exec.query, "currentLocationCoordinates(agg: LAST) "+locationSelection)
	_, errs := gqlparser.LoadQueryWithRules(parsedSchema, exec.query, nil) // nil = default validation rules
	require.Empty(t, errs, exec.query)

	rec := call(`{` + base + `"signalRequests":[{"name":"speed","agg":"AVG) other: x"}]}`)
	require.Empty(t, exec.query)
	require.Contains(t, rec.Body.String(), "invalid aggregation")
}

// renderRaw renders a tool's template with args exactly as server-garage does,
// bypassing the wrapper.
func renderRaw(t *testing.T, name string, args map[string]any) (selection, query string) {
	t.Helper()
	out, err := OverrideMCPTools(MCPTools)
	require.NoError(t, err)
	tool := findTool(t, out, name)
	tmpl, err := template.New(name).Option("missingkey=error").Parse(tool.SelectionTemplate)
	require.NoError(t, err)
	var buf strings.Builder
	require.NoError(t, tmpl.Execute(&buf, args))
	return buf.String(), strings.Replace(tool.Query, mcpserver.SelectionPlaceholder, buf.String(), 1)
}

func TestTemplates_HostileInputNeverReachesQuery(t *testing.T) {
	hostileName := `x } other: signals(subject:"d") { timestamp`
	hostileAgg := `AVG) other: signalsLatest(subject:"x") { lastSeen } y: speed(agg: AVG`
	req := func(name, agg, alias string) map[string]any {
		m := map[string]any{"name": name, "agg": agg}
		if alias != "" {
			m["alias"] = alias
		}
		return map[string]any{"signalRequests": []any{m}}
	}
	cases := []struct {
		name, tool string
		args       map[string]any
		marker     string
		valid      bool // caller text is dropped and the remainder is valid
	}{
		{"hostile name", toolTimeSeries, req(hostileName, "AVG", ""), rejectUnknownSignal, false},
		{"hostile agg", toolTimeSeries, req("speed", hostileAgg, ""), rejectBadAgg, false},
		{"hostile alias", toolTimeSeries, req("speed", "AVG", `evil: other: signals(subject:"d") { timestamp } z: `), "", true},
		{"unknown name", toolTimeSeries, req("notASignal", "AVG", ""), rejectUnknownSignal, false},
		{"wrong-type agg", toolTimeSeries, req("currentLocationCoordinates", "MED", ""), rejectBadAgg, false},
		{"too many requests", toolTimeSeries, names(101), rejectTooMany, false},
		{"latest hostile", toolLatest, map[string]any{"signalNames": []any{hostileName}}, rejectUnknownSignal, false},
		{"latest lastSeen", toolLatest, map[string]any{"signalNames": []any{"lastSeen"}}, rejectUnknownSignal, false},
		{"latest too many", toolLatest, map[string]any{"signalNames": make([]any, 101)}, rejectTooMany, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sel, q := renderRaw(t, tc.tool, tc.args)
			for _, bad := range []string{"other", "evil", "signalsLatest(", "signals(subject", "y:", "z:", "lastSeen }"} {
				require.NotContains(t, sel, bad)
			}
			if tc.marker != "" {
				require.Contains(t, sel, tc.marker)
			}
			_, errs := gqlparser.LoadQueryWithRules(parsedSchema, q, nil) // nil = default validation rules
			if tc.valid {
				require.Empty(t, errs)
				return
			}
			require.NotEmpty(t, errs, "rendered query must fail validation: %s", q)
			if tc.marker != "" {
				require.Contains(t, errs.Error(), tc.marker)
			}
		})
	}
	t.Run("hostile name 101 entries do not render caller text", func(t *testing.T) {
		sel, _ := renderRaw(t, toolTimeSeries, names(101))
		require.NotContains(t, sel, "speed")
	})
}

func TestTemplates_ValidAliasOnlyWhenItMatches(t *testing.T) {
	sel, q := renderRaw(t, toolTimeSeries, map[string]any{"signalRequests": []any{
		map[string]any{"name": "speed", "agg": "MIN", "alias": "speed_MIN: "},
		map[string]any{"name": "speed", "agg": "MAX", "alias": "speed_MAX: "},
	}})
	require.Contains(t, sel, "speed_MIN: speed(agg: MIN)")
	_, errs := gqlparser.LoadQueryWithRules(parsedSchema, q, nil) // nil = default validation rules
	require.Empty(t, errs)
}

func rawCall(body string) (*httptest.ResponseRecorder, string) {
	var got string
	h := NormalizeSignalToolCalls(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = string(b)
	}), testMaxBody)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body)))
	return rec, got
}

// testMaxBody stands in for the server's body cap (app.MaxHTTPBodyBytes,
// which graph cannot import).
const testMaxBody = 4 << 20

// errReader fails every read the way a client hang-up does.
type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

// The wrapper reads up to the cap it is given: a body over 1 MiB but under
// the cap reaches the handler, a body over the cap is 413, and a read that
// fails for any other reason is 400, not 413.
func TestWrapper_BodyReadLimits(t *testing.T) {
	var reached bool
	h := NormalizeSignalToolCalls(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }), testMaxBody)
	serve := func(body io.Reader) int {
		reached = false
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/mcp", body))
		return rec.Code
	}
	padded := func(n int) io.Reader {
		return strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list","pad":"` + strings.Repeat("x", n) + `"}`)
	}

	require.Equal(t, http.StatusOK, serve(padded(2<<20)))
	require.True(t, reached, "a 2 MiB body is under the cap")

	require.Equal(t, http.StatusRequestEntityTooLarge, serve(padded(testMaxBody)))
	require.False(t, reached)

	require.Equal(t, http.StatusBadRequest, serve(errReader{}))
	require.False(t, reached)
}

func TestWrapper_FailsClosedOnEnvelopeVariants(t *testing.T) {
	args := `{"subject":"s","signalNames":["speed } x"]}`
	call := func(env string) string {
		return `{"jsonrpc":"2.0","id":1,` + env + `}`
	}
	bodies := map[string]string{
		"Method key":     call(`"method":"tools/call","Method":"x","params":{"name":"dq_get_latest_signals","arguments":` + args + `}`),
		"Params key":     call(`"method":"tools/call","Params":{},"params":{"name":"dq_get_latest_signals","arguments":` + args + `}`),
		"Name key":       call(`"method":"tools/call","params":{"name":"dq_get_latest_signals","Name":"dq_get_signals_time_series","arguments":` + args + `}`),
		"Arguments key":  call(`"method":"tools/call","params":{"name":"dq_get_latest_signals","Arguments":{},"arguments":` + args + `}`),
		"duplicate key":  call(`"method":"tools/call","method":"x","params":{"name":"dq_get_latest_signals","arguments":` + args + `}`),
		"duplicate name": call(`"method":"tools/call","params":{"name":"a","name":"dq_get_latest_signals","arguments":` + args + `}`),
		"escaped batch":  `[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"dq\u005fget_latest_signals","arguments":` + args + `}}]`,
		"plain batch":    `[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"dq_get_latest_signals","arguments":` + args + `}}]`,
	}
	for name, b := range bodies {
		t.Run(name, func(t *testing.T) {
			rec, got := rawCall(b)
			require.Equal(t, http.StatusBadRequest, rec.Code)
			require.Empty(t, got, "must not reach the handler")
		})
	}
}

func TestWrapper_EscapedToolNameIsValidated(t *testing.T) {
	rec, got := rawCall(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"dq\u005fget_latest_signals","arguments":{"signalNames":["speed } x"]}}}`)
	require.Empty(t, got)
	require.Contains(t, rec.Body.String(), "unknown signal")
}

func TestWrapper_NumbersSurviveRewrite(t *testing.T) {
	_, got := rawCall(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"dq_get_signals_time_series","arguments":{"subject":"s","n":12345678901234567890,"signalRequests":[{"name":"speed","agg":"AVG"}]}}}`)
	require.Contains(t, got, "12345678901234567890")
	require.Contains(t, got, `"alias":""`)
}

// The time series tool text lists exactly the kinds and aggregations the
// template accepts: every agg enum value of every SignalAggregations kind,
// string signals included.
func TestTimeSeriesDescriptionMatchesTemplate(t *testing.T) {
	tools, err := OverrideMCPTools([]mcpserver.ToolDefinition{{Name: toolTimeSeries}, {Name: toolLatest}})
	require.NoError(t, err)
	desc := tools[0].Description
	require.Contains(t, desc, "float, location or string signals")
	for kind, enum := range map[string]string{"float": "FloatAggregation", "location": "LocationAggregation", "string": "StringAggregation"} {
		want := "for " + kind + " signals: " + strings.Join(enumNames(parsedSchema.Types[enum]), ", ")
		require.Contains(t, desc, want)
		require.Contains(t, tools[0].Args[len(tools[0].Args)-1].Description, want)
	}
	require.Contains(t, desc, "TOP")
}

// The too-many marker names the real cap.
func TestRejectTooManyNamesTheCap(t *testing.T) {
	require.Equal(t, fmt.Sprintf("tooManySignalsRequested_limit_%d", MaxMCPSignalEntries), rejectTooMany)
	require.Contains(t, timeSeriesSelectionTemplate(), rejectTooMany)
}
