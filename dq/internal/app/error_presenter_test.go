package app

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/DIMO-Network/server-garage/pkg/gql/errorhandler"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
	"github.com/vektah/gqlparser/v2/gqlerror"
)

func codedErr(code string) *gqlerror.Error {
	return &gqlerror.Error{Message: "m", Extensions: map[string]any{"code": code}}
}

func TestPresentLogLevel(t *testing.T) {
	canceled := codedErr(errorhandler.CodeInternalServerError)
	canceled.Err = fmt.Errorf("query: %w", context.Canceled)

	for _, tc := range []struct {
		name string
		err  *gqlerror.Error
		want zerolog.Level
	}{
		{"not found", codedErr(errorhandler.CodeNotFound), zerolog.DebugLevel},
		{"parse", codedErr(errorhandler.CodeGraphQLParseFailed), zerolog.DebugLevel},
		{"validation", codedErr(errorhandler.CodeGraphQLValidationFailed), zerolog.DebugLevel},
		{"complexity limit", codedErr(codeComplexityLimitExceeded), zerolog.DebugLevel},
		{"bad user input", codedErr(errorhandler.CodeBadUserInput), zerolog.WarnLevel},
		{"bad request", codedErr(errorhandler.CodeBadRequest), zerolog.WarnLevel},
		{"unauthorized", codedErr(errorhandler.CodeUnauthorized), zerolog.WarnLevel},
		{"forbidden", codedErr(errorhandler.CodeForbidden), zerolog.WarnLevel},
		{"too many requests", codedErr(errorhandler.CodeTooManyRequests), zerolog.WarnLevel},
		{"internal", codedErr(errorhandler.CodeInternalServerError), zerolog.ErrorLevel},
		{"unavailable", codedErr(errorhandler.CodeServiceUnavailable), zerolog.ErrorLevel},
		{"uncoded", &gqlerror.Error{Message: "m"}, zerolog.ErrorLevel},
		{"canceled internal", canceled, zerolog.WarnLevel},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, presentLogLevel(tc.err))
		})
	}
}

func TestErrorPresenter_LogsAtLevel(t *testing.T) {
	var buf bytes.Buffer
	ctx := zerolog.New(&buf).WithContext(context.Background())
	got := errorPresenter(ctx, codedErr(errorhandler.CodeBadRequest))
	require.Equal(t, "m", got.Message)
	require.Contains(t, buf.String(), `"level":"warn"`)

	buf.Reset()
	got = errorPresenter(ctx, fmt.Errorf("duckdb: password=hunter2"))
	require.Equal(t, "internal server error", got.Message)
	require.Contains(t, buf.String(), `"level":"error"`)
}

func TestQueryPolicy_ValidationErrorLoggedAtDebug(t *testing.T) {
	var buf bytes.Buffer
	ctx := zerolog.New(&buf).Level(zerolog.DebugLevel).WithContext(context.Background())
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/query",
		strings.NewReader(`{"query":"{ noSuchField }"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	newServer(mcpTestSchema()).ServeHTTP(rec, req)
	require.Contains(t, rec.Body.String(), "noSuchField")
	require.Contains(t, buf.String(), `"level":"debug"`)
	require.NotContains(t, buf.String(), `"level":"error"`)
}
