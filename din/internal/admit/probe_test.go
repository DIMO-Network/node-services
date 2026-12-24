package admit

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/pkg/dpop"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/time/rate"
)

func probeAdmitter(t *testing.T, status int, body string, identity func(context.Context) (string, error)) *Admitter {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	key, err := dpop.GenerateKey()
	require.NoError(t, err)
	if identity == nil {
		identity = func(context.Context) (string, error) { return "din-token", nil }
	}
	return &Admitter{
		Upstream: newDefaultPacer(), ProbeCaller: "did:dimo:din",
		Authorizer: &OrgHost{BaseURL: srv.URL, Key: key, Identity: identity},
	}
}

func TestProbe(t *testing.T) {
	tests := []struct {
		name     string
		status   int
		body     string
		identity func(context.Context) (string, error)
		ok       bool
		reason   string
	}{
		{"not covered means a working issuer", 403, `{"error":"no grant","code":"not_covered"}`, nil, true, ""},
		{"a grant is fine", 200, `{"chain":["` + grant + `"]}`, nil, true, ""},
		{"403 without a code: not an issuer", 403, `{"error":"only a configured issuer may call /authorize"}`, nil, false, ReasonOrgHostNotIssuer},
		{"401: the node is not registered", 401, `{"error":"unauthenticated: unknown issuer","code":"invalid_token"}`, nil, false, ReasonOrgHostNotIssuer},
		{"429: host busy", 429, `{"error":"too many requests from this node","code":"too_many_requests"}`, nil, false, ReasonOrgHostBusy},
		{"503: host busy", 503, `{"error":"busy, retry later","code":"busy"}`, nil, false, ReasonOrgHostBusy},
		{"5xx: host down", 503, `busy`, nil, false, ReasonOrgHostDown},
		{"dauth down", 200, `{}`, func(context.Context) (string, error) { return "", errors.New("dauth 500") }, false, ReasonDauth},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ok, reason := probeAdmitter(t, tt.status, tt.body, tt.identity).Probe(context.Background())
			assert.Equal(t, tt.ok, ok)
			assert.Equal(t, tt.reason, reason)
		})
	}
}

func TestProbe_HostUnreachable(t *testing.T) {
	a := probeAdmitter(t, 200, `{}`, nil)
	a.Authorizer.(*OrgHost).BaseURL = "http://127.0.0.1:1"
	ok, reason := a.Probe(context.Background())
	assert.False(t, ok)
	assert.Equal(t, ReasonOrgHostDown, reason)
}

// The probe takes one turn from the global pace and none from a relay's share.
func TestProbe_PacedGlobally(t *testing.T) {
	a := probeAdmitter(t, 403, `{"code":"not_covered"}`, nil)
	never := rate.Every(time.Hour) // so a slow run does not refill what was taken
	a.Upstream = NewPacer(never, 10, never, 10, 10)
	before := a.Upstream.global.Tokens()
	a.Probe(withSource(context.Background(), "did:dimo:relay"))
	assert.Less(t, a.Upstream.global.Tokens(), before)
	assert.Zero(t, a.Upstream.sources.len())
}
