package app

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/DIMO-Network/node-services/internal/httpmw"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
)

// sourceIPLogged runs LoggerMiddleware (behind ClientIP when trusted is set)
// and returns the log line the handler writes.
func sourceIPLogged(t *testing.T, trusted []netip.Prefix, peer string, headers map[string]string) string {
	t.Helper()
	var buf bytes.Buffer
	logger := zerolog.New(&buf)
	h := LoggerMiddleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		zerolog.Ctx(r.Context()).Info().Msg("x")
	}))
	if trusted != nil {
		h = httpmw.ClientIP(trusted)(h)
	}
	r := httptest.NewRequest(http.MethodGet, "/query", nil)
	r.RemoteAddr = peer
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	h.ServeHTTP(httptest.NewRecorder(), r.WithContext(logger.WithContext(r.Context())))
	return buf.String()
}

func TestLoggerMiddlewareSourceIPCannotBeSpoofed(t *testing.T) {
	spoofed := map[string]string{"X-Forwarded-For": "203.0.113.66", "X-Real-IP": "203.0.113.77"}

	line := sourceIPLogged(t, nil, "198.51.100.7:4444", spoofed)
	assert.Contains(t, line, `"sourceIp":"198.51.100.7"`)
	assert.NotContains(t, line, "203.0.113.")

	line = sourceIPLogged(t, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, "198.51.100.7:4444", spoofed)
	assert.Contains(t, line, `"sourceIp":"198.51.100.7"`, "an untrusted peer's headers are ignored")

	// Behind a trusted proxy the log names the client the rate limit counts.
	line = sourceIPLogged(t, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, "10.1.2.3:4444", map[string]string{"X-Forwarded-For": "1.1.1.1, 203.0.113.9", "X-Real-IP": "203.0.113.77"})
	assert.Contains(t, line, `"sourceIp":"203.0.113.9"`)
}
