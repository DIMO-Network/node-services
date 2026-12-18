package app

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/DIMO-Network/server-garage/pkg/gql/errorhandler"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type scalarErrResponse struct {
	Errors []struct {
		Message    string         `json:"message"`
		Path       []any          `json:"path"`
		Extensions map[string]any `json:"extensions"`
	} `json:"errors"`
}

// gqlgen reports scalar unmarshal errors outside the field interceptors, so
// maskRawErrors never sees them: a bad Time must be coded where it is
// unmarshalled, name the input, and never show a Go type.
func TestTimeScalarErrors_AreCodedInputErrors(t *testing.T) {
	const (
		varQuery = `query Q($f: Time!) { signals(subject: "did:x", interval: "1h", from: $f, to: "2026-01-02T00:00:00Z") { timestamp } }`
		fromMsg  = "from: expected an RFC 3339 time string, e.g. 2026-01-02T15:04:05Z"
	)
	for _, tc := range []struct {
		name     string
		query    string
		vars     map[string]any
		wantMsg  string
		wantPath []any
	}{
		{
			name:     "literal garbage",
			query:    `{ signals(subject: "did:x", interval: "1h", from: "not-a-time", to: "2026-01-02T00:00:00Z") { timestamp } }`,
			wantMsg:  fromMsg,
			wantPath: []any{"signals", "from"},
		},
		{name: "variable garbage", query: varQuery, vars: map[string]any{"f": "nope"}, wantMsg: fromMsg, wantPath: []any{"signals", "from"}},
		{name: "number", query: varQuery, vars: map[string]any{"f": 1735689600}, wantMsg: fromMsg, wantPath: []any{"signals", "from"}},
		{name: "object", query: varQuery, vars: map[string]any{"f": map[string]any{"a": 1}}, wantMsg: fromMsg, wantPath: []any{"signals", "from"}},
		{
			name:     "nested input field",
			query:    `{ cloudEvents(subject: "did:x", filter: {after: "yesterday"}) { data } }`,
			wantMsg:  "after: expected an RFC 3339 time string, e.g. 2026-01-02T15:04:05Z",
			wantPath: []any{"cloudEvents", "filter", "after"},
		},
	} {
		check := func(t *testing.T, raw []byte) {
			t.Helper()
			var resp scalarErrResponse
			require.NoError(t, json.Unmarshal(raw, &resp), string(raw))
			require.Len(t, resp.Errors, 1, string(raw))
			assert.Equal(t, tc.wantMsg, resp.Errors[0].Message)
			assert.Equal(t, errorhandler.CodeBadUserInput, resp.Errors[0].Extensions["code"])
			assert.Equal(t, tc.wantPath, resp.Errors[0].Path)
			for _, leak := range []string{"float64", "map[", "internal server error"} {
				assert.NotContains(t, string(raw), leak)
			}
		}

		t.Run(tc.name+" over /query", func(t *testing.T) {
			body, err := json.Marshal(map[string]any{"query": tc.query, "variables": tc.vars})
			require.NoError(t, err)
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "/query", strings.NewReader(string(body)))
			req.Header.Set("Content-Type", "application/json")
			newServer(mcpTestSchemaErr(nil)).ServeHTTP(rec, req)
			check(t, rec.Body.Bytes())
		})

		t.Run(tc.name+" over /mcp", func(t *testing.T) {
			// Variables arrive from JSON, so numbers are float64 as they would be.
			var vars map[string]any
			if tc.vars != nil {
				b, err := json.Marshal(tc.vars)
				require.NoError(t, err)
				require.NoError(t, json.Unmarshal(b, &vars))
			}
			out, err := newMCPExecutor(mcpTestSchemaErr(nil)).Execute(context.Background(), tc.query, vars)
			require.NoError(t, err)
			check(t, out)
		})
	}
}
