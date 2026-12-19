package auth

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	jwtmiddleware "github.com/auth0/go-jwt-middleware/v2"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
)

func TestErrorHandlerDebugAndCounts(t *testing.T) {
	cases := []struct {
		reason string
		err    error
		status int
	}{
		{"missing", jwtmiddleware.ErrJWTMissing, http.StatusBadRequest},
		{"malformed_header", fmt.Errorf("error extracting token: %w", errors.New("bad scheme")), http.StatusInternalServerError},
		{"invalid", fmt.Errorf("wrap: %w", jwtmiddleware.ErrJWTInvalid), http.StatusUnauthorized},
	}
	for _, tc := range cases {
		t.Run(tc.reason, func(t *testing.T) {
			var buf bytes.Buffer
			logger := zerolog.New(&buf).Level(zerolog.DebugLevel)
			req := httptest.NewRequest(http.MethodPost, "/query", nil)
			req = req.WithContext(logger.WithContext(req.Context()))
			rec := httptest.NewRecorder()
			before := testutil.ToFloat64(jwtRejectedTotal.WithLabelValues(tc.reason))

			ErrorHandler(rec, req, tc.err)

			require.Equal(t, tc.status, rec.Code)
			require.InDelta(t, before+1, testutil.ToFloat64(jwtRejectedTotal.WithLabelValues(tc.reason)), 0)
			require.Contains(t, buf.String(), `"level":"debug"`)
			require.NotContains(t, buf.String(), `"level":"error"`)
		})
	}
}
